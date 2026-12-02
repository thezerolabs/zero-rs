# Aeron

The load of [the shape](../README.md) on Aeron, as three systems of the
runner, which all print `system=aeron`:

| System | Level | What runs | `transport` |
|---|---|---|---|
| `aeron-ipc` | `none` | The writer offers each message on a publication over shared memory (`aeron:ipc`); a receiver, a process of its own on the same media driver, decides it and answers with its number on a second stream. | `ipc` |
| `aeron-udp` | `none` | The same, with both streams over UDP on the loopback interface (`aeron:udp?endpoint=127.0.0.1:<port>`), through the one media driver. | `udp` |
| `aeron-ipc` | `disk` | Aeron Archive records the IPC stream into the run's data folder, each write flushed to the device; the recording's position acknowledges each message whose end it has passed. No receiver: the archive stores the messages. | `ipc` |
| `aeron-cluster` | `quorum` | Aeron Cluster of three members, each a process of its own with its media driver, its archive (the cluster's log, flushed as for `disk`), its consensus module and the clustered service, which decides each committed message and answers the client with its number on the egress. The writer is a client of the cluster. | `udp` |

Written for Aeron 1.47 (Aeron, Archive and Cluster, in its `aeron-all`
jar) and a JDK 17 or later. Every process here is Java: the writer
(`Main.java`), the receiver (`Receiver.java`), the cluster's members
(`Member.java`), and the media drivers, which are Aeron's own main classes
given a properties file of this folder.

## Build and run, offline

Nothing is fetched. The owner puts Aeron's `aeron-all` jar on the machine
(it holds Agrona, Aeron's codecs, Archive and Cluster), and names it:

```text
COMPARE_AERON_JARS=/opt/aeron/aeron-all-1.47.<n>.jar
COMPARE_JAVA_HOME=/opt/jdk-21     # or JAVA_HOME, or java and javac on the PATH
bench/compare/run.sh --system aeron            # the three systems
bench/compare/run.sh --system aeron-cluster    # one of them
```

`driver.sh build` compiles the four sources and the shared code with
`javac --release 17`. `driver.sh run`:

1. makes a directory for each media driver, new for the run, in
   `/dev/shm` (memory, as Aeron's documentation says for Linux) when there
   is one, else in the run's data folder, and removes it after the run;
2. starts the system's processes, each a JVM with `../common/jvm.options`
   and this folder's `jvm.options`, its output in the run's logs:
   - `none`: `io.aeron.driver.MediaDriver` with `media-driver.properties`,
     and the receiver;
   - `disk`: `io.aeron.archive.ArchivingMediaDriver` with
     `archive.properties`, its archive in the run's data folder
     (`COMPARE_DATA/archive`), on the device under test;
   - `quorum`: the writer's `MediaDriver`, and the three members, member
     `i` with its data in `COMPARE_DATA/member<i>`;
3. runs the writer, which waits up to 180 s for its media driver, then for
   the receiver's streams (`none`), the recording (`disk`) or the
   cluster's leader (`quorum`), and only then starts the schedule;
4. stops the processes (TERM, then KILL after 60 s) however the run ends,
   removes the media drivers' directories, and fails the run if one of
   the processes ended before the writer did.

The ports are the runner's (`COMPARE_PORTS`): over UDP, the stream is on
the first and the answers on the second; the archive of `disk` has its
control channel on the first, which the writer does not use (it reaches
the archive over its local control channel, IPC); member `i` of the
cluster takes the `6i+1`th to `6i+6`th (ingress, consensus, log, catch-up,
archive control, log control), and the writer's egress is the 19th. The
archives' and the consensus modules' replication channels take a port from
the system (`:0`).

Where the machine has cores set aside for the test,
`COMPARE_AERON_CPUS` gives each process its cores, a word for each,
separated by spaces, each a core or a list of cores as `taskset` takes it
(`"2-4 5"`): for `none`, the media driver then the receiver; for `disk`,
the media driver with its archive; for `quorum`, the writer's media driver
then the three members. They are apart from the writer's, the runner's
`COMPARE_CPUS`.

With `COMPARE_AERON_CPUS` set, every Aeron process of the run also takes
Aeron's settings for the least latency, `low-latency.properties`: dedicated
threads that spin instead of parking (the conductor's busy spin, the
sender's and receiver's no-op), log buffers that are whole files touched
when mapped, and the archive's conductor and recorder spinning; each
member also has its consensus module and its service spin. Each spinning
thread wants a core of its own, so each word should name as many cores as
its process has such threads: three for a media driver, five for the
media driver with its archive (`disk`), one for the receiver, and seven
for a member (its media driver, the archive's conductor and recorder, the
consensus module and the service). Fewer, and the threads take turns on
the cores they share. Without `COMPARE_AERON_CPUS`, the processes keep
Aeron's defaults, which back off and park when idle. The line says which
in its field `idle` (`spin` or `default`).

Every JVM has the 4 GiB heap of `../common/jvm.options`, touched at the
start: a `quorum` run takes five of them, 20 GiB, besides the media
drivers' buffers. The version on the line is read from the name of the
`aeron-all` jar.

## What it runs

| System | Level | Runs | The acknowledgement promises |
|---|---|---|---|
| `aeron-ipc` | `none` | every size and rate of the list | The receiver has taken the message from the stream, in its order, and run the decide step on it, and its answer has come back to the writer. Nothing is written to a disk: the streams are memory. |
| `aeron-udp` | `none` | every size and rate of the list | The same, over UDP on the loopback interface. |
| `aeron-udp` | `disk` | not run | A local recording of a UDP stream is made from the publisher's own buffers, so its figures would be those of IPC. |
| `aeron-ipc` | `disk` | every size and rate of the list | The archive has written the message into the recording's file and the write has been followed by a flush of the file's data to the device (`FileChannel.force(false)`, `aeron.archive.file.sync.level=1`) that had returned, before the recording's position, read by the writer, passed the end of the message. |
| `aeron-cluster` | `quorum` | every size and rate of the list | The cluster has committed the message, which it does once a majority of its three members have it in their logs, each log the archive's recording with each write flushed as for `disk`; the leader's service has run the decide step on it, and its answer has come back to the client. The three members share one machine. |
| `aeron-ipc`, `aeron-udp` | `quorum` | not run | `quorum` is Aeron Cluster, which `aeron-cluster` runs. |
| `aeron-cluster` | `none`, `disk` | not run | A cluster has three members and a log on each; one member is not a cluster. |

The configuration is Aeron's defaults, but for what each run needs set:
the directories, the channels and ports above, the flush of the archive
(`file.sync.level` 1, its catalog too, and the consensus module's
`fileSyncLevel` 1) and the archive's recording events off. With cores of
its own (`COMPARE_AERON_CPUS`) it also takes `low-latency.properties`,
above; without, its default threading mode and idle strategies (back off,
then park) are left as they are. Its term lengths, MTU and socket buffers
are its defaults either way. The fields of its own on the line are `mode`
(`ipc`, `udp`, `archive`, `cluster`), `ack` and `idle`, with
`file_sync_level` for `disk` and `members` for `quorum`.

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
| One stream, one writer | one exclusive publication on stream 1001 (`Main.java:99`, `:151`), or one session of the cluster's ingress (`Main.java:228`); nothing else publishes on it |
| Compression off | Aeron compresses nothing: the bytes are offered as they are (`Main.java:118`, `:168`, `:228`) |
| Each message handed over once; a refusal not offered again | `Main.java:115-120`, `:165-174`, `:225-231`: one `offer` for each message; `BACK_PRESSURED`, `NOT_CONNECTED` and the rest are refusals under Aeron's word (`Setup.java`, `why`); `ADMIN_ACTION` alone is offered again at once (`:119`, `:169`, `:229`), the writer held up meanwhile, as `../common/README.md` says |
| The decide step, where a handler runs | `Receiver.java:42-43` (`none`); `Member.java:130-131` (`quorum`): the counter and the message kept, `../common/Decide.java`; at `disk` the archive stores the messages, and nothing decides |
| One acknowledgement for each message | `none`: one answer of 8 bytes for each message, sent until taken (`Receiver.java:47-53`); `disk`: the recording's position covers each message whose end it has passed, and each is acknowledged by itself (`Main.java:179-184`); `quorum`: one answer on the egress for each message, sent until taken (`Member.java:135-141`) |
| The clock read once the acknowledgement is in hand | `Main.java:106`, `:202` (`System.nanoTime()` in the handler of each answer); `Main.java:179-180` (the position read, then the clock) |
| Taking acknowledgements never waits for sending, nor sending for them; on one thread, a look at least every 64 messages | the writer's own thread does both: `poll` after each burst takes every answer there is, up to 64 polls of 256 fragments (`Main.java:127-131`, `:236-240`), and never waits |
| The levels | `Main.java:61-63` (which mode runs which level); `driver.sh:22-41` (`can`); `archive.properties:17-18` and `Member.java:73-74`, `:90` (the flushes) |
| The cluster's session kept open in the grace | `Main.java:243`: a keep-alive after a second without an offer |
| The line says the transport, and `nodes` | `Main.java:79`, `:83`, `:87`, `:92` |

## Documentation followed

The pages each setting and call here follows, for Aeron 1.47. They are
named as remembered: none was opened while this driver was written, so
neither the pages nor what they say for 1.47 is checked, and each is to be
opened and checked against 1.47 before any figure is published.

| Page | What here follows it |
|---|---|
| Aeron's wiki (`github.com/real-logic/aeron/wiki`), "Configuration Options" | `media-driver.properties`; in `low-latency.properties`, `aeron.threading.mode`, the conductor's, sender's and receiver's idle strategies, `aeron.term.buffer.sparse.file` and `aeron.pre.touch.mapped.memory` |
| Aeron's wiki, "Aeron Archive" | `archive.properties` (the directory, the control, local control and replication channels, recording events, `file.sync.level` and `catalog.file.sync.level`); the archive's idle strategies in `low-latency.properties`; `Main.java`'s archive client and its recording |
| Aeron's wiki, "Performance Testing" | the low-latency settings as a set: dedicated threads, busy-spin and no-op idle strategies, no sparse files, mapped memory touched before the run |
| Aeron's wiki, "Aeron Cluster", and the cluster samples of `aeron-samples` (`io.aeron.samples.cluster`) | `Member.java`: `ClusteredMediaDriver.launch`, `ClusteredServiceContainer.launch`, the members string, the log channel with manual control, one `clusterDir`, the answer on the egress |
| The Javadoc of `aeron-all` 1.47 (`javadoc.io`): `Publication`, `Subscription`, `AeronArchive`, `RecordingPos`, `ConsensusModule.Context`, `ClusteredServiceContainer.Context`, `ClusteredService` | the calls listed under "Not checked here" |
| Aeron's wiki, the page on running on Java 16 and later | `jvm.options` (`--add-opens=java.base/sun.nio.ch`) |

## Not checked here

This driver has not been compiled or run: the machine it was written on had
no JDK it could use and no Aeron. These were written from memory of Aeron's
documentation, samples and API and are not checked against 1.47:

- the client calls: `Aeron.connect(new Aeron.Context().aeronDirectoryName(dir))`,
  `addExclusivePublication`, `addSubscription`, `isConnected()` on both,
  `offer(DirectBuffer, int, int)` and its codes (`Publication.BACK_PRESSURED`,
  `NOT_CONNECTED`, `ADMIN_ACTION`, `CLOSED`, `MAX_POSITION_EXCEEDED`),
  `Subscription.poll(FragmentHandler, int)`, `FragmentAssembler`, and
  `aeron.countersReader()`;
- that `io.aeron.driver.MediaDriver` and
  `io.aeron.archive.ArchivingMediaDriver`, as main classes, read the
  properties files they are given as arguments and run until TERM;
- the archive's properties (`aeron.archive.dir`, `control.channel`,
  `local.control.channel`, `local.control.stream.id`,
  `replication.channel`, which recent releases require,
  `recording.events.enabled`, `file.sync.level`,
  `catalog.file.sync.level`), and that the local control stream is 10;
- `AeronArchive.connect` with a `Context` of `aeron(...)`,
  `controlRequestChannel`, `controlRequestStreamId` and
  `controlResponseChannel`, all over IPC; `startRecording(channel, stream,
  SourceLocation.LOCAL)`; and `stopRecording(Publication)`;
- `RecordingPos.findCounterIdBySession(counters, publication.sessionId())`
  at `Main.java:155`: a recent release may have deprecated or removed it
  in favour of `RecordingPos.findCounterIdBySession(counters,
  publication.sessionId(), archive.archiveId())`, with the archive's id.
  Which of the two 1.47 has is not known here, so the line keeps the first
  until the first compile;
- that with `file.sync.level` 1 the archive flushes each write before it
  moves the recording's position, so that the position never passes a
  byte not yet flushed;
- the cluster: `ClusteredMediaDriver.launch(MediaDriver.Context,
  Archive.Context, ConsensusModule.Context)`,
  `ClusteredServiceContainer.launch`, the form of `clusterMembers`
  (`id,ingress,consensus,log,catchup,archive` separated by `|`), the log
  channel with `control-mode=manual` and a control endpoint for each
  member, `ConsensusModule.Context.replicationChannel`, which recent
  releases require, and `ConsensusModule.Context.fileSyncLevel`; one
  `clusterDir` shared by the consensus module and the service
  (`Member.java:80-82`), as Aeron's cluster samples are remembered to have
  it, with their mark files and the recording log side by side;
- that the cluster commits a position only once a majority of the members'
  recordings of the log have passed it, each recording's position moving
  only after its flush, so that a commit means `quorum`;
- the `ClusteredService` interface of 1.47 (`onStart`, `onSessionOpen`,
  `onSessionClose`, `onSessionMessage`, `onTimerEvent`, `onTakeSnapshot`,
  `onRoleChange`, `onTerminate`, the others having defaults), and that a
  follower's `ClientSession.offer` succeeds without sending;
- the cluster's client: `AeronCluster.connect` with `aeron(...)`,
  `ownsAeronClient(false)`, `egressListener`, `egressChannel`,
  `ingressChannel` and `ingressEndpoints`, `offer`, `pollEgress`,
  `sendKeepAlive`, `clusterSessionId`, `leaderMemberId`, and
  `EgressListener` having `onMessage` as its one method without a default;
  and that the session times out after about 10 s without a message or a
  keep-alive, which is why the writer sends one each second in the grace;
- the settings of `low-latency.properties`: the names
  `aeron.threading.mode`, `aeron.conductor.idle.strategy`,
  `aeron.sender.idle.strategy`, `aeron.receiver.idle.strategy`,
  `aeron.term.buffer.sparse.file`, `aeron.pre.touch.mapped.memory`,
  `aeron.archive.idle.strategy` and `aeron.archive.recorder.idle.strategy`,
  and that an idle strategy is given by its class's full name (Aeron
  ignores a name it does not know, so a wrong one leaves its default in
  place); that the archive runs a conductor and a recorder thread of its
  own; `SystemUtil.loadPropertiesFiles(String[])`, which `Member` calls
  before it makes any context so that the contexts take the settings as
  their defaults; and `idleStrategySupplier` on the contexts of the
  consensus module and the service;
- the module opened in `jvm.options` for JDK 17 and later, and whether
  Aeron or Agrona needs others;
- the jar's file name, `aeron-all-1.47.<n>.jar`, from which the version is
  read.
