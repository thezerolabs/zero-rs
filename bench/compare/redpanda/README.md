# Redpanda

The load of [the shape](../README.md) on Redpanda, at `none`, `disk` and
`quorum`: the writer sends each message, through the Apache Kafka Java
client, to partition 0 of one topic, and the producer's callback for that
message is its acknowledgement. The brokers are separate processes on the
same machine, reached over TCP on the loopback interface: the line says
`transport=tcp`. Redpanda stores messages and runs no handler, so there is
no decide step: it stores them.

Written for Redpanda 25.1, the Kafka Java client (`kafka-clients`) 3.9, and
a JDK 17 or later. The writer is written in Java, with the Kafka client,
so that it shares its loop, its message and its histogram with the other
drivers (`../common/`).

## Build and run, offline

Nothing is fetched. The owner puts Redpanda, the Kafka client's jar and the
jars it needs on the machine, and names them:

```text
COMPARE_REDPANDA=/opt/redpanda/bin/redpanda   # the redpanda program, not rpk
COMPARE_KAFKA_JARS=/opt/kafka-clients/lib/*   # kafka-clients-3.9.<n>.jar, slf4j-api, ...
COMPARE_JAVA_HOME=/opt/jdk-21                 # or JAVA_HOME, or java and javac on the PATH
bench/compare/run.sh --system redpanda
```

The Kafka client needs `slf4j-api` on the path; it loads `lz4-java`,
`snappy-java` and `zstd-jni` only to compress, which these runs do not, but
they do no harm there.

`driver.sh build` compiles `Main.java` and the shared code with
`javac --release 17`. `driver.sh run`:

1. writes a configuration for each broker from `broker.yaml` into the
   run's logs, with ports the runner chose (`COMPARE_PORTS`: the Kafka, RPC
   and admin ports of broker `i` are its `3i+1`th, `3i+2`th and `3i+3`th);
2. starts the brokers, each as
   `redpanda --redpanda-cfg <file> --smp 1 --memory 2G --unsafe-bypass-fsync=false`
   with `--overprovisioned`, or, when `COMPARE_REDPANDA_CPUS` gives cores
   (below), under `taskset -c <core>` with `--cpuset <core>`, with its data in the run's
   data folder (`COMPARE_DATA/broker<i>`), which must be on the device
   under test, and its output in the run's logs;
3. runs the writer, which waits up to 180 s for the brokers to form their
   cluster, makes the topic, waits until its partition has a leader with
   every replica in sync, and then starts the schedule;
4. stops the brokers (TERM, then KILL after 60 s) however the run ends,
   and fails the run if a broker ended before the writer did.

`COMPARE_REDPANDA_MEMORY` changes the memory of each broker (2G unless
set). Where the machine has cores set aside for the test,
`COMPARE_REDPANDA_CPUS` names one for each broker, separated by spaces
(`"2 3 4"`), apart from the writer's, and each broker runs pinned to its
core and polls as Redpanda does in production. Without it the brokers are
not pinned to a core of their own: they run on the cores the run has (the
runner's `COMPARE_CPUS`, which `taskset` gives the driver and so every
process it starts, or every core), as Redpanda's documentation says for a
machine they share (`--overprovisioned`: no busy polling), since a
`--smp 1` broker would otherwise pin itself to the first core it may use,
all three to the one core (see "Not checked here"). The writer's cores are
the runner's `COMPARE_CPUS`. The page says which.

The version on the line is the first word that `redpanda --version`
prints, without its `v`; the client's is read from the name of the
`kafka-clients` jar.

## What it runs

| Level | Brokers | Runs | The acknowledgement promises |
|---|---|---|---|
| `none` | 1 | every size and rate of the list | `acks=1`: the leader, the one broker, has appended the message to the partition's log, in its order. It has not waited for the disk: the broker flushes the log afterwards, on its own schedule (the topic's `flush.ms` and `flush.bytes`, at their defaults). |
| `disk` | 1 | every size and rate of the list | `acks=all` on a topic with one replica: the broker has the message in the partition's log and has flushed the log to the device (`fdatasync`) since. Write caching is off, its default, and the brokers run with `--unsafe-bypass-fsync=false`. |
| `quorum` | 3 | every size and rate of the list | `acks=all` on a topic with three replicas on three brokers: the Raft group of the partition has the message flushed to the device, as for `disk`, on a majority of its three replicas, the leader one of them. The three brokers share one machine. |

The configuration is Redpanda's defaults, but for the addresses, ports,
data folders and seeds in `broker.yaml`, which every cluster needs. One
broker starts a cluster of its own; three are given each other as seeds and
start one cluster together. The topic, `compare`, has one partition and is
made with the topic's defaults: no compression of its own (`producer`),
the default segment size and retention. A run of 1,024 bytes at 1,000,000 a
second writes about 1.9 TB to each broker's data folder; the device needs
the room.

The producer's configuration is the Kafka client's defaults, but for:

| Setting | Value | Why |
|---|---|---|
| `acks` | `1` at `none`, `all` at `disk` and `quorum` | the level |
| `compression.type` | `none` | the shape: compression off |
| `enable.idempotence` | `false` at `none`, `true` (the default) at `disk` and `quorum` | Kafka allows idempotence only with `acks=all` |
| `retries` | `0` at `none`; the default at `disk` and `quorum` | the client keeps a stream in order through its retries only with idempotence; without it, a retried batch can land after a later one, so at `none` a batch that fails is refused and what is acknowledged is in order |
| `key.serializer`, `value.serializer` | `ByteArraySerializer` | the message is bytes; the key is null for every message |

The client gathers messages into batches as it does by default (its
`linger.ms` and `batch.size`), which is what the shape allows: the writer
hands each message over by itself, when it is due, and takes one
acknowledgement for each. The fields of its own on the line are `acks`,
`replicas`, `client`, `compression`, `idempotence` and `retries`.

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
| One stream: one topic with one partition; every message to that partition, with the same key | `Main.java:36`, `:135` (one partition); `Main.java:87` (partition 0, the key null for every message) |
| Nothing else writes during a run | the brokers are started for the run, empty (`driver.sh:46-86`), and the topic is made by the run (`Main.java:135`) |
| Compression off, in the system and its client | `Main.java:58` (`compression.type=none`); the topic keeps the producer's (`producer`, its default) |
| Each message handed over once; a client that blocks blocks the writer | `Main.java:87-97`: one `producer.send` for each message; `send` blocks while the client's buffer is full, holding the writer up (`Main.java:88`); a failure is counted as refused, by the callback (`:94`) or, for an exception, by the shared writer; the client's own retries at `disk` and `quorum` are its own, inside the one hand-over, and keep the order (idempotence, `:63`) |
| At `none`, the message taken in its order | `Main.java:65-66` (`retries=0` without idempotence): a batch that fails is refused, never written after a later one |
| One acknowledgement for each message | `Main.java:90-96`: one callback for each record |
| The clock read once the acknowledgement is in hand | `Main.java:92`: `System.nanoTime()` in the callback, which runs once the broker's answer for the record is in the client |
| Taking acknowledgements never waits for sending, nor sending for them | two threads: the writer sends on its own, the client's I/O thread takes the answers and runs the callbacks (`Main.java:90`); `poll` does nothing (`Main.java:101`) |
| The decide step | none: Redpanda stores the messages, and runs no handler |
| The levels | `Main.java:48-49` (`acks` and replicas from the level), `:57`, `:135` (the topic's replicas); `driver.sh:39-41` (one broker, or three for `quorum`); `driver.sh:80` (`--unsafe-bypass-fsync=false`); write caching left off (`broker.yaml`) |
| The line says `transport=tcp`, and `nodes` the brokers that hold the partition | `Main.java:110` |

## Documentation followed

The pages each setting and call here follows, for Redpanda 25.1 and
`kafka-clients` 3.9. They are named as remembered: none was opened while
this driver was written, so neither the pages nor what they say for these
versions is checked, and each is to be opened and checked against them
before any figure is published.

| Page | What here follows it |
|---|---|
| Redpanda's documentation (`docs.redpanda.com`), "Broker Configuration Properties" | `broker.yaml`: the data directory, `node_id`, `seed_servers`, `empty_seed_starts_cluster`, the RPC, Kafka and admin addresses and their advertised forms |
| Redpanda's documentation, "Cluster Configuration Properties" and its page on write caching | that write caching is off by default (`write_caching_default`), so that `acks=all` waits for the flush |
| Redpanda's documentation, "Topic Configuration Properties" | the topic: one partition, its replicas, `flush.ms` and `flush.bytes` at their defaults |
| Redpanda's documentation, "rpk redpanda start", for the options it hands the `redpanda` program | `driver.sh`: `--smp`, `--memory`, `--overprovisioned`, `--cpuset`, `--unsafe-bypass-fsync=false` |
| Apache Kafka's documentation for 3.9 (`kafka.apache.org/39/documentation`), "Producer Configs" | the producer's table above, and the defaults it keeps (`linger.ms`, `batch.size`) |
| The Javadoc of `kafka-clients` 3.9: `KafkaProducer`, `Admin` | the calls listed under "Not checked here" |

## Not checked here

This driver has not been compiled or run: the machine it was written on had
no JDK it could use, no Kafka client and no Redpanda. These were written
from memory of Redpanda's and the Kafka client's documentation and are not
checked against Redpanda 25.1 and `kafka-clients` 3.9:

- the keys of `broker.yaml`: `redpanda.data_directory`, `node_id`,
  `empty_seed_starts_cluster`, `seed_servers` as a list of
  `{host: {address, port}}` in YAML's flow form, `rpc_server` and
  `advertised_rpc_api` (`address`, `port`), `kafka_api` and
  `advertised_kafka_api` (lists of `address`, `port`), and `admin`; and
  that a broker whose configuration has no `pandaproxy` or
  `schema_registry` section starts neither;
- the options of the `redpanda` program: `--redpanda-cfg`, `--smp`,
  `--memory`, `--unsafe-bypass-fsync=false`, `--default-log-level=info`,
  `--overprovisioned` and `--cpuset`; that `--overprovisioned` turns off
  the pinning of the shard and its busy polling, and that without it or
  `--cpuset` the one shard is pinned to the first core the process may
  use; that `--cpuset <core>` is taken under `taskset -c <core>`; and that
  `redpanda --version` prints `v<version>` as its first word and exits;
- that the program starts without `rpk`, without the tuning `rpk` does and
  without `developer_mode`, on a machine that was not tuned (on ext4, with
  the default `fs.aio-max-nr`), and only warns of what it would rather
  have; and whether `/opt/redpanda/bin/redpanda` runs the server in its
  own process or as a child, which decides whether TERM reaches it (if it
  does not, the runner stops what is left);
- that in 25.1 write caching is off by default (the cluster property
  `write_caching_default`), so that `acks=all` is acknowledged only once
  the message is flushed on a majority of the replicas, and that `acks=1`
  is acknowledged once the leader has appended the message, before any
  flush, the flush following on the topic's `flush.ms` and `flush.bytes`;
- the client's defaults in 3.9: `linger.ms` 0 (a later release makes it 5)
  and `batch.size` 16,384; that `enable.idempotence=false` with `acks=1`,
  and `retries=0` with it, are taken without complaint;
- that `KafkaProducer.send`, on a failure, either calls the callback with
  it or throws, never both: if it did both, a message would be counted
  twice as refused;
- the admin calls: `Admin.create(Properties)`,
  `describeCluster().nodes()`, `createTopics(...).all()`,
  `describeTopics(...).allTopicNames()` (3.1 and later), and
  `TopicPartitionInfo.leader()` and `isr()`; and that Redpanda reports
  every replica in sync once the new partition has its leader;
- the jar's file name, `kafka-clients-3.9.<n>.jar`, from which the
  client's version is read.
