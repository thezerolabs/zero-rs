# Architecture

zero-rs is built in layers. Each layer is a crate, and depends only on the
layers below it. Every decision named here as `Dn` is in
[DECISIONS.md](DECISIONS.md), with its reason.

```
   clients: HTTP/1.1, HTTP/2, HTTP/3, HTTPS, WebSocket, SSE, MQTT, SMTP, native
                                     │
   server        edge threads: socket → link → carrier → gateway → decode
                                     │      edge port (bounded queues)
   runtime       partition threads · follower threads · blob workers
                                     │
   engine        decide → apply → batch → write → sync → answer
                                     │
   storage       log (wal) · snapshots and views (store) · blobs (blob)
                                     │
   io            files with completions · clocks · threads · simulated disk
                                     │
   core          the App contract, ids, records, storage traits
```

## The contract: `zero-rs-core`

An application implements `App`:

- `decide(state, command, ctx, facts) -> Result<Reply, Rejection>` turns a
  command into facts. It may not do I/O, read a clock or use randomness:
  everything it may depend on is passed in.
- `apply(state, fact, ctx)` folds a fact into the state, both live and on
  replay.
- `query(state, query, ctx) -> Answer` answers from the state.
- `publish(fact, out)` says what a subscriber sees of a fact.
- `on_timer(state, timer)` turns a timer that fired into a command.
- `snapshot` and `restore` let a partition start from a snapshot instead of
  the whole log.
- The codecs say how facts and replies are written to the log, and how
  commands and queries arrive over the network. A reply's form for clients
  may differ from its form in the log (D114).

The log holds facts, not commands (fixed rule 6). Replay is `apply` over the
facts, so a change to `decide` never changes the past.

This crate also defines the interfaces of everything that stores something:
`Log`, `LogReader`, `SnapshotStore`, `ViewStore` and the `ViewReader` that
reads a view while it is written, `BlobStore` and `Sink`. It does no I/O and
reads no clock.

## Below the engine

- **`zero-rs-base`** holds the building blocks: bounded single- and
  multi-producer queues, a slab, a histogram, CRC-32C, a seeded random
  number generator, and `SmallBytes`, the byte string that keys travel in,
  which holds a short key inline.
- **`zero-rs-io`** holds files with a completion interface (`Pending`, then
  `Ready`), the real directory (`StdDir`, with io_uring on Linux when
  available), a simulated disk with fault injection (`SimDisk`), clocks, and
  threads pinned to cores.
- **`zero-rs-wal`** is the log. Each partition has one append-only log in
  preallocated, zero-filled segment files. A batch is one write with two
  checksums, and an append is reported only after it is synced. At open, a
  torn last batch is cut off; damage anywhere else is reported and never
  skipped. The format is documented in the crate.
- **`zero-rs-store`** holds snapshot stores and view stores, on files or in
  memory. A view's checkpoint is written in the same write as the changes it
  covers (fixed rule 5).
- **`zero-rs-blob`** stores content-addressed blobs, named by their SHA-256.

## The engine: `zero-rs-engine`

An `Engine` is one partition, as a state machine. Requests go in and
outcomes come out. It never blocks, never reads a clock and starts no thread
(fixed rule 8). The runtime drives it on a thread, and the simulator drives
the same code against a simulated disk.

How a command goes through it:

1. **Intake.** The engine takes a request only while it has room. A request
   with no room is refused `Overloaded` (fixed rule 7).
2. **Idempotency.** A command whose idempotency key the partition remembers
   gets the stored reply, and is not decided again (fixed rule 3, D42, D43).
3. **Decide.** `decide` runs against the current state.
4. **Apply.** The facts are applied at once, so the next command sees them.
5. **Batch.** The record goes into the batch being built.
6. **Write and sync.** While one batch is being synced, the next one
   collects. That is group commit without a timer: under load, batches grow
   to whatever arrives during one sync.
7. **Answer.** Only once the sync returns (fixed rule 1). This holds for
   everything that could reveal an undurable fact: a rejection, a query
   answer, a stored reply, an item pushed to a subscriber.

If a write or a sync fails, the partition stops. Everything waiting is
refused `Stopped`, which means the outcome is unknown, and the sync is never
retried (fixed rule 2).

Followers read the log behind the partition, and only ever see durable
records:

- the **replica** keeps a second copy of the state and saves snapshots from
  it, so the partition never pauses for one (D47);
- **view followers** feed projections into view stores;
- **sink followers** deliver records downstream, at least once (D74).

## The runtime: `zero-rs-runtime`

`Runtime::builder(app)` starts:

- one thread per partition, optionally pinned to a core;
- follower threads (one by default, D87);
- blob workers, four by default, each with its own handle onto the blob
  store (D234).

A key is routed to its partition by a hash. The number of partitions is
recorded on disk and cannot change (D86).

Embedded callers use a `Handle`. Each request returns a `Call`, which is a
future and also has a blocking `wait` (D80). Once a call is over, its reply
slot is kept by the thread it ended on for that thread's next call, so a
call allocates nothing once the thread is warm (D251). Subscriptions are
bounded buffers. A subscriber that falls behind is told `Lagged`, with the
position to resume from (D71, D81).

A server uses **edge ports** instead. An edge port is a pair of bounded
queues between one edge thread and every partition. It is sized so that an
answer always fits: a partition never waits for an edge and never drops an
answer (D82). Sleeping and waking use a flag and a fence on both sides, so
no wake-up is lost (D83). A panic in the application stops only its
partition (D84).

## Replication: `zero-rs-cluster`

A runtime started with `Builder::group` is one node of a group of 2f + 1.
Each of its partitions drives a `Replica` of `zero-rs-cluster`: Viewstamped
Replication with protocol-aware recovery, as a state machine that does no
I/O. The primary of the current view orders the batches its engine writes,
and a batch is committed once f + 1 replicas hold it durably. A replica that
cannot trust its superblock takes no part until it has followed its primary
(D311).

- A replica's log is a file per batch (`zr_store::batches`, D350), kept apart
  from the partition's log as a single node, which a replica never reads
  (D359).
- Every replica keeps a standby, a copy of the partition fed only by
  committed batches, which snapshots, views and sinks follow (D340, D353).
  Its snapshots let the log go (D366, D379, D486), and go to a replica that
  needs what its peers released (D367, D368).
- Replicas talk through `PeerLinks`: in memory in tests, `TcpLinks`, or
  `TlsLinks` with mutual TLS in the server (D351, D392). Over TCP and TLS
  a link begins with a hello each way that says the cluster, replica,
  versions of the peer protocol, and how its node places keys; a link whose
  ends share no version or place keys otherwise carries nothing.
- Queries are answered through a quorum by default (D384).

## The gateway: `zero-rs-gateway`

Every protocol turns what arrives into the same `Message`: a command,
query, signal, subscribe or unsubscribe, with a routing key, a payload and an
optional idempotency key, position and credential. Every reply is the same
`Reply`. The gateway puts each message through fixed steps (D95):

1. size limits (D96);
2. the early-data rule: in 0-RTT, only what is safe to repeat; anything else
   is answered `TooEarly`;
3. the connection's own bookkeeping: its subscriptions and the requests it
   has on their way (D97, D98);
4. the checks, in slots: authenticate, tenant, authorize, rate limit, and
   custom checks. Only a check can say who sent a message;
5. a position to read after must come from the partition that owns the key;
6. the backend.

The checks run in memory and never block (gateway fixed rule 3).

A protocol is a **carrier**. It drives a `Connection`, which offers streams,
and it hands messages to the gateway through `Dispatch`. A carrier holds wire
formats only (gateway fixed rule 1), so the same command means the same thing
over every protocol (gateway fixed rule 2).

## Protocols

| Crate | What it is |
|---|---|
| `zero-rs-transport` | TCP and TLS links (rustls), and QUIC endpoints (quinn-proto): bytes and datagrams in and out, no sockets |
| `zero-rs-http` | the HTTP binding interface shared by every HTTP version |
| `zero-rs-h1` | HTTP/1.1 |
| `zero-rs-web` | the HTTP handler, the plain binding, server-sent events and WebSocket |
| `zero-rs-hcodec` | the Huffman code that HPACK and QPACK share |
| `zero-rs-h2` | HTTP/2 |
| `zero-rs-h3` | HTTP/3 and QPACK |
| `zero-rs-wire` | the native protocol: length-prefixed frames, ALPN `zr1` |
| `zero-rs-mqtt` | MQTT 3.1.1 |
| `zero-rs-smtp` | SMTP, storing each message as a blob |
| `zero-rs-jmap` | JMAP over HTTP |

Each carrier is written against the `Connection` interface and tested over
an in-memory connection. None of them touches a socket.

JMAP is a binding, not a carrier: it is mounted with
`Server::builder(..).binding(..)` and served on every HTTP version the
server has. Each method call becomes one gateway message, made strictly in
order, with the method's JSON arguments as the payload (D127 to D129).

## Server mode: `zero-rs-server`

A server runs `edges` edge threads (D100). Each has:

- its own `mio` poll;
- its own edge port and gateway;
- on Linux, a socket of its own for every listener, bound with
  `SO_REUSEPORT`, so the kernel spreads connections and HTTP/3 datagrams
  across the edge threads by a hash of their addresses (D210, D211). On
  Darwin and the BSDs the edge threads share one socket per TCP listener.

A connection stays on the edge thread that accepted it.

On Linux every edge thread serves HTTP/3 (D211). For each HTTP/3 listener
it holds a UDP socket and a QUIC endpoint of its own. The endpoints issue
connection IDs that name them, so a datagram that lands on another edge, as
after a client's address changes, is passed on to the edge that holds its
connection. On Darwin and the BSDs the first edge thread serves HTTP/3
(D119).

The edge threads share one memory budget for what connections hold for
their clients between calls: request bodies still arriving, HTTP/2 and
HTTP/3 stream buffers, WebSocket messages and MQTT packets still arriving,
the content of mail being received, and output the client has not taken.
Past it, a request whose body is arriving is answered 503, output that does
not fit is given up, a WebSocket is closed with 1013, a mail message is
answered 452 and an MQTT connection is closed (D213, D242).

What a connection speaks is decided by its listener:

- **Plain HTTP** is told apart from HTTP/2 prior knowledge by its first four
  bytes (D103).
- **TLS** is decided by ALPN when the handshake completes, except on an
  SMTPS listener, which speaks SMTP whatever the client offers (D185), and
  after STARTTLS on a plain SMTP listener, where the carrier that asked goes
  on over TLS (D190).
- **HTTP/3** has its own TLS configuration, with ALPN `h3` and early data
  on (D120). HTTP/1.1 and HTTP/2 responses advertise it with `alt-svc`
  (D121).
- **The native protocol, MQTT, SMTP and SMTPS** each have listeners of their
  own. A plain SMTP connection turns into TLS with STARTTLS where the server
  has a certificate (D190, D191).

One turn of an edge thread's loop (D101):

1. accept new connections;
2. deliver what the partitions answered;
3. fire deadlines;
4. serve each ready connection: read the socket into the link, drive the
   carrier, write the link's output;
5. serve HTTP/3: read the datagrams into the endpoints, several in one
   call where the system allows (D212), and pass on those of other edges'
   connections; drive the carriers of the connections that have something
   to do, and send what the endpoints have (D122).

The loop sleeps in the poll only after telling its edge port that it is
about to. A partition with something for it wakes it through the poll's
waker.

Decoding commands and encoding replies happen on the edge thread (D102). The
partition thread spends its time deciding.

`GET /healthz` reports whether any partition has stopped (D105). Shutdown
stops the server before the runtime, so answers already decided still reach
their clients (D106).

## Extensions

| Crate | What it adds |
|---|---|
| `zero-rs-auth` | checks: signed bearer tokens, and a static access list |
| `zero-rs-tenancy` | checks: every message gets a tenant, whose name goes in front of its routing key; a token bucket per tenant or principal |
| `zero-rs-seal` | `Sealed<A>`, an `App` that wraps another and encrypts facts, replies and snapshots at rest, with key rotation |
| `zero-rs-sinks` | a sink in memory, a sink to JSON-lines files that loses nothing and writes nothing twice, and a way for several partitions to share one sink |

Each one plugs into an interface that is already there: a check slot, an
`App`, or a `Sink`.

## Testing

- **`zero-rs-sim`** runs the engine, the real log and the real snapshot
  store against the simulated disk, with crashes, restarts, failed writes
  and syncs, lost and damaged snapshots, and unsynced directory changes
  that each survive a crash or not, all on a seeded schedule. It checks
  that every request gets exactly one answer, that nothing is acknowledged
  before it is durable or lost after, that nothing is invented or decided
  twice, that replays and snapshots give the same state, that the
  snapshots a replica falls back on read back intact, and that a stopped
  engine only refuses. It takes no component's word for durability: it
  reads the log below the engine. It found nine faults while it was
  written (D115 to D118, D132, D133), and one more since (D172). It also runs
  groups of replicas over a simulated network, with partitions, crashes,
  lost disks and damaged snapshot chunks, and holds every replica's log and
  every snapshot to the log the group committed (D374).
- **`fuzz/`** holds twelve fuzz targets, for the protocol parsers, the log's
  records, and the files of snapshots, blobs and views, in a workspace of
  its own (D459).
- **`zero-rs-testkit`** holds the sample ledger application, a log in
  memory and checks that any `Log`, snapshot store or view store must pass.
- **`zero-rs-bench`** measures latency and throughput, and runs a sample
  server to try clients against.

## The repository

```
crates/     core base io wal store blob engine cluster runtime gateway
            transport wire client server sim testkit zero-rs (the facade)
protocols/  http h1 web hcodec h2 h3 mqtt smtp jmap
ext/        auth tenancy seal sinks
bench/      benchmarks and the sample server
fuzz/       fuzz targets, a workspace of its own
docs/       this file, GUARANTEES.md, DECISIONS.md, BENCHMARKS.md
```

Packages are named `zero-rs-<name>`. The facade, `zero-rs`, re-exports each
of them as a module, behind features.
