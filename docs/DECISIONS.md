# Decisions

A running record of the decisions behind zero-rs, in the order they were made.
Each entry says what was decided and why. Entries are never rewritten; a later
entry that changes an earlier one says so.

"Owner" means a decision the project owner made. "Delegated" means a decision
taken on the owner's behalf during the build, under the owner's instruction to
decide and record.

## Set by the owner

| # | Decision |
|---|---|
| O1 | zero-rs is a standalone core engine that any application or platform can build on. |
| O2 | Embedded library first. Server mode is a layer over the same library. |
| O3 | For Rust users only. No Wasm tier and no code hot-swap in the first version. |
| O4 | Single node in the first version. |
| O5 | MIT licence, from 0.2.0 on. (0.1.0 and 0.1.1 were published as MIT OR Apache-2.0 and stay that way.) |
| O6 | Written from scratch. Ideas are carried over from earlier work; code is not. |
| O7 | Three requirements are not negotiable: very high throughput at massive concurrency, very low latency at massive concurrency, and latencies measured in microseconds. |
| O8 | The server has a gateway with protocol adapters that turn every protocol into one gateway message. |
| O9 | HTTP/3 by default, falling back to what the client supports. |
| O10 | Everything is built in one pass, with the whole test suite run at the end. |

## Fixed rules

These follow from O7 and from the durability promise. Code and tests are held
to them.

Engine:

1. A command is acknowledged only after the sync of its record returns.
2. A failed write or sync stops the partition. The sync is never retried.
3. Idempotency is enforced in the engine, so it holds for every protocol.
4. One writer per partition.
5. A view's checkpoint is written in the same write as the view's update.
6. The log holds facts, not commands.
7. Everything is bounded. A full queue refuses; nothing waits without limit.
8. Cores are state machines with no I/O inside, so the simulator runs the same code as production.

Gateway:

1. An adapter holds wire formats only. It never touches the log or the state.
2. The same command serves every protocol.
3. Checks run in memory and never block.
4. Early data is accepted only for requests that are safe to repeat: queries, and commands that carry an idempotency key. Anything else is answered 425 Too Early.
5. Every parser has limits on size, depth and time.
6. A client that stops reading is told to resume, or is disconnected.

## Delegated decisions

### Architecture

| # | Decision | Why |
|---|---|---|
| D1 | The gateway owns the mechanism and not the policy. Authentication, tenancy, authorisation and rate limits plug into check slots. | Keeps the core free of any one product's rules. |
| D2 | Connections live on edge cores. A message crosses to the partition core that owns its key once, through a bounded queue, and the reply crosses back once. | One writer per partition, and no connection ever blocks a partition. |
| D3 | zero-rs owns its log on local storage. A database is only ever a downstream sink. | The latency requirement rules out a network hop before the acknowledgement. |
| D4 | A full queue refuses at once with a retry hint. | Bounded memory and bounded latency under overload. |
| D5 | A signal goes through the partition that owns its key, so it is ordered with that key's commands, but it is never written to the log. | Ordering without the cost of durability for things that do not need it. |
| D6 | QUIC comes from `quinn-proto` with `rustls`. The HTTP/1.1, HTTP/2 and HTTP/3 framing, HPACK, QPACK and the WebSocket codec are written in this repository. | `quinn-proto` is a state machine with no I/O and no runtime, which fits rule 8. The `h2` and `h3` crates need an async runtime, which does not. |
| D7 | MQTT and SMTP ship as carriers with a plain binding. JMAP ships as its core envelope; what mail means stays in the product. | The engine is general; mail semantics are not. |

### Repository

| # | Decision | Why |
|---|---|---|
| D8 | One virtual workspace: `crates/` for the engine and server, `protocols/` for adapters, `ext/` for extensions, `bench/` for benchmarks. Sub-crates are published as `zero-rs-*`; `zero-rs` is the facade. | Dependencies point one way, down the layers, and the compiler enforces it. |
| D9 | The workspace version is 0.2.0. | First version with the engine; the licence changes with it (O5). |
| D10 | `unsafe` is allowed only in `base` and `io`. Every other crate has `#![forbid(unsafe_code)]`. | Keeps the code that needs review for memory safety in two places. |
| D11 | HTTP is split into five crates instead of the one the first sketch showed: `http` (the request model and the interfaces), `h1`, `h2`, `h3` (one carrier each) and `web` (the request handler, WebSocket, server-sent events and the plain binding). `hcodec` holds the Huffman code HPACK and QPACK share. | Each HTTP version depends only on the model, never on another version, and each can be built and tested alone. |

### Contract (`core`)

| # | Decision | Why |
|---|---|---|
| D12 | An application is one type implementing `App`, and the engine is generic over it. | Every call on the hot path is a direct call; no dynamic dispatch per command. |
| D13 | `decide` gets the state by shared reference and returns facts; `apply` folds one fact into the state. Recovery is `apply` over the log. | Rule 6, and it makes replay exact. |
| D14 | The routing hash (FNV-1a with a finaliser) is part of the on-disk contract and is pinned by a test. | It decides which partition owns a key, so it can never change for a log that has data. |
| D15 | A log record holds the time, the routing key, the encoded reply, the facts, and the idempotency key and timer id when there are any. | The reply is stored so a repeated command gets the same answer after a restart; the timer id makes timer firing replayable. |
| D16 | Durable timers are set and cancelled while applying facts. A timer that fires becomes a command; its record names the timer. | Timers are rebuilt by replay and survive a restart without a second store. |
| D17 | Storage is behind small interfaces in `core`: `Log`, `SnapshotStore`, `ViewStore`, `BlobStore`, `Sink`. Each has a conformance suite in `testkit`. | Every backend is replaceable, and a replacement can prove itself. |

### Gateway

| # | Decision | Why |
|---|---|---|
| D18 | The connection interface is shaped by QUIC: many streams, both directions, per-stream flow control, reset and stop. TCP and TLS are the one-stream case. | HTTP/3 is the default (O9), so the widest transport defines the interface. |
| D19 | A carrier is given time; it never reads a clock. Readable and writable events are reported once, not repeatedly. | Rule 8, and it keeps the event loop from spinning. |
| D20 | A topic is a routing key. Subscribing to a key delivers what the application publishes for that key's records, and the signals sent to that key. | The partition that owns the key orders everything a subscriber sees. |
| D21 | A subscriber that falls behind is told so (`Lagged`) and dropped. It reads the state again and subscribes again. Replaying a subscription from the log is not in this version. | Gateway rule 6 with bounded memory; catch-up from the log can be added behind the same message later. |
| D22 | Gateway messages have one binary encoding (`gateway::codec`). The native protocol frames it over a byte stream and the WebSocket binding carries it in binary messages. | One client codec serves both. |
| D23 | The principal, the tenant and the early-data mark are never read from the wire. Only check slots and the transport set them. | A client cannot claim an identity. |
| D24 | Request bodies are buffered whole up to a per-route limit before the handler sees them. | Simple and bounded. Streaming uploads can be added behind the handler interface. |

### Tables

| # | Decision | Why |
|---|---|---|
| D25 | The Huffman code is generated from the text of RFC 7541 by a script kept in the repository, and tested against the RFC's own examples. The same goes for the HPACK and QPACK static tables. | Typing 257 codes by hand is how subtle interoperability bugs are made. |

### Disk and clock (`io`)

| # | Decision | Why |
|---|---|---|
| D26 | `io` holds the disk, the clock and thread naming and pinning. Sockets are not behind it: the server uses `mio` readiness directly on every platform in this version. | The disk is where durability and the simulator live, so it needs one narrow interface. Network completion I/O can be added later without touching the engine. |
| D27 | Write-and-sync is one asynchronous operation. The portable backend runs it on a helper thread per file; on Linux, when the kernel allows it, `io_uring` runs it as a write linked to a data sync on a small ring per file. | The partition core never blocks in a system call, and the two backends are interchangeable behind one interface. |
| D28 | Two sync modes. `Full` is the default: `fdatasync` on Linux, `F_FULLFSYNC` on macOS. `Os` is a plain `fsync`, for tests and development only. | On macOS a plain `fsync` does not reach the platter, so it cannot back a durability promise. |
| D29 | Buffers are plain `Vec<u8>` and files are opened without `O_DIRECT` in this version. A file that is prepared is filled with zeros, not only reserved, and a file that could not be prepared is removed. Unix only. | Zero-filled files make appends overwrite allocated blocks, so the sync does not also have to commit allocation. Direct I/O is a later optimisation behind the same interface. |
| D30 | The simulated disk keeps, loses or tears unsynced writes per 512-byte sector at a crash; a failed sync settles the fate of the writes it covered at once, so a later sync cannot save them; a failed write lands a prefix of whole sectors; directory changes need a directory sync; open handles die at a crash. | These are the failures real disks and file systems show, and the ones the log's recovery has to survive. |

### The log (`wal`)

| # | Decision | Why |
|---|---|---|
| D31 | The log is a run of fixed-size segment files, each prepared and zero-filled ahead of need under its final name. A segment's 64-byte header is written in the same write as its first batch. | No rename and no extra sync on the append path; a blank segment is recognisable because it is all zeros. |
| D32 | A batch is one frame: a 32-byte header with its own checksum, then the records, with a checksum over the body. A batch never spans segments. Thirty-two zero bytes where a header would be mark the end of data. | One write and one sync per group commit, and recovery can tell where data ends. |
| D33 | Recovery tells a torn write from damage by what follows it. A last batch that is incomplete and followed only by zeros is cut off. Anything else that fails a checksum is reported as corruption and the log does not open. | Cutting off acknowledged records silently is worse than refusing to start. The one case that cannot be told apart is damage confined to the body of the very last batch. |
| D34 | Every open writes the last whole batch again, clears whatever follows it, and syncs before anything is appended. | After a failed sync the batch may sit in the page cache without being on disk. If the process restarts and the machine does not, a later sync would not cover it, and a later crash would lose it from the middle of the log. |
| D35 | A failed write or sync stops the log for good. A batch larger than the log's limit is turned down without stopping it, and an empty append writes nothing. | Fixed rule 2. The size check happens before anything is written, so there is nothing to be in doubt about. |
| D36 | Readers on other threads share the durable position with the writer and never read past it. | Followers must never act on a record that could still be lost. |
| D37 | Storage is released a whole sealed segment at a time, oldest first, and only when the segment after it has a durable header. Release is called through a reader, from the follower thread. | A crash can never leave the log without a segment that says where it had got to, and unlinking files never holds up the writer. |

### The engine

| # | Decision | Why |
|---|---|---|
| D38 | Facts are applied to the state when a command is decided, not when its record becomes durable. Every outcome that could reveal them is held until all records decided before it are durable: replies, rejections, query answers, a repeated command's stored reply, items pushed to subscribers. | The next command must see the previous one's effect without waiting for the disk, and nothing a caller is told may rest on something that could still be lost. |
| D39 | Group commit is double buffering with no timer: one batch in flight, one being built. A batch goes out the moment the one before it is durable. | Batches grow with load on their own. Under light load a command waits for exactly one sync. |
| D40 | A record is encoded and checked for size before any of its facts is applied. A record that can never fit in a batch is refused as too large; one that does not fit in the batch being built is refused as overloaded. | If a record could be refused after its facts were applied, the state would be ahead of the log. |
| D41 | Any error from an append stops the engine, including one that does not stop the log. Everything still waiting for durability is refused with `Stopped`, which means the outcome is unknown, and all later input is refused. | The state already holds the facts of the failed batch, so nothing decided on it can be trusted. A caller with an idempotency key finds out what happened after the restart. |
| D42 | The idempotency table is bounded by entries and by bytes, forgets the oldest first, is rebuilt by replay and is part of the snapshot. | Fixed rules 3 and 7. A restart remembers exactly what the running partition remembered. |
| D43 | An idempotency key is scoped to its routing key. | Two callers who happen to pick the same key for different things must not get each other's replies. The record already holds both, so replay needs nothing new. |
| D44 | A command that causes no facts and carries no idempotency key writes no record. A rejected command writes nothing and is decided again if it is retried. The reply is stored in the record only when the command carries an idempotency key. | Nothing is written that recovery does not need. |
| D45 | Every timer that fires writes a record carrying the timer's id, even when it leads to no facts. A timer's command comes from the application itself and does not pass through `before_decide`. | A timer that fired must not fire again after a restart. |
| D46 | Record timestamps never go backwards within a partition, across restarts included. | The wall clock can step back; an application may rely on the order of the times it is shown. |
| D47 | Snapshots are taken by a follower that replays the log into its own copy of the state on another thread. The partition core never pauses for one. A snapshot holds the application's snapshot, the idempotency table and the timers, with a checksum. | Serialising a large state takes milliseconds, which the partition core does not have. |
| D48 | Log storage is released only up to the snapshot before the newest one, and never past the position of the slowest view or sink. | If the newest snapshot turns out to be damaged, the one before it can still be replayed forward. |
| D49 | `Durability::Relaxed` releases outcomes when they are decided. The log still syncs every batch. | For workloads that prefer latency to the promise, without a second code path in the log. It is off by default. |
| D50 | The engine is generic over the token that says where an outcome goes. It never looks inside it. | The runtime uses a reply address, the simulator uses a number, and the engine stays free of both. |

### Publish and subscribe

| # | Decision | Why |
|---|---|---|
| D51 | Subscriptions are held by the partition that owns the key, in memory. What subscribers are sent for a fact is decided by `App::publish`, called only when the key has subscribers. | No cost for keys nobody listens to, and the application chooses what leaves the system. |
| D52 | Who receives an item is settled when the record is decided, and the item is sent when the record is durable. | A subscriber can never receive an item from before its `Subscribed`, nor one built on a fact that was lost. |
| D53 | The number of subscriptions and the number of items waiting to be sent are both bounded. A subscriber that cannot be served is sent `Lagged` once and removed. | Fixed rule 7 and gateway rule 6. |

### The runtime

| # | Decision | Why |
|---|---|---|
| D54 | One bounded queue of requests per partition, many producers. One bounded queue of outcomes per edge core, with a wake-up. | Each message crosses cores once in each direction (D2). |
| D55 | Requests cross to the partition core already decoded, and outcomes cross back still typed. Decoding and encoding happen on the edge core. | The partition core is the scarce resource; parsing belongs where there are many cores. An embedded caller pays for no encoding at all. |
| D56 | The partition core leaves requests in its queue while the engine has no room, so a full system refuses at the producer. | The refusal costs the producer one failed push and costs the partition core nothing. |
| D57 | An idle partition core spins briefly, then yields, then parks. Producers wake it. | Microsecond latency under load without burning a core when there is nothing to do. |
| D58 | Snapshots, views and sinks run on one follower thread per partition. Blob store work runs on its own worker thread. | None of them may ever block the partition core or an edge core. |

### Protocol bindings

| # | Decision | Why |
|---|---|---|
| D59 | The plain HTTP binding: `POST /c/{name}` is a command, `GET` or `POST /q/{name}` a query, `POST /s/{name}` a signal, `GET /sub?key=` a subscription as server-sent events, `GET /ws` a WebSocket carrying gateway messages, `POST /blobs` and `GET /blobs/{hash}-{len}` the blob store, `GET /healthz` a liveness check. The routing key comes from `?key=` or the `zr-key` header, the idempotency key from the `idempotency-key` header, the credential from a bearer `authorization` header. | A product can use the engine over HTTP before writing a binding of its own, and the same handler serves HTTP/1.1, HTTP/2 and HTTP/3. |
| D60 | Refusals map to HTTP status codes in one place: overloaded 503 with `retry-after`, stopped 503, unauthorized 401, forbidden 403, too large 413, bad message 400, too early 425, rate limited 429, not found 404, unsupported 501, shutting down 503, internal 500. A rejection by the application is 422. | Every HTTP version and every binding answers the same way. |
| D61 | HPACK lives in `h2` and QPACK in `h3`. QPACK runs with a dynamic table of size zero. | Each codec is tested against its own RFC's examples. A static-only QPACK cannot stall a stream waiting for table updates, and the dynamic table can be added later without changing the carrier. |
| D62 | The native protocol: ALPN `zr1`, a four-byte client preface, then frames of a four-byte length, a type byte and a body carrying gateway messages in the binary encoding. | The cheapest path for clients that are written for the engine. |
| D63 | MQTT 3.1.1 with a fixed topic layout: publishing to `c/<name>/<key>` is a command, to `s/<name>/<key>` a signal, and subscribing to `t/<key>` follows a key. No wildcards, no QoS 2, no retained messages and no will. | The subset that maps onto the gateway message without inventing semantics the engine does not have. |
| D64 | SMTP stores the message body as a blob and then issues one command, `smtp.message`, keyed by the first recipient, with the envelope as JSON and an idempotency key derived from the content. No STARTTLS and no AUTH in this version. | The body never passes through the log, and a retried delivery is not recorded twice. |
| D65 | JMAP is the core envelope only: the session resource, the API endpoint, result references and `Core/echo`. Methods ending in `/get`, `/query`, `/changes` and `/queryChanges` are queries; the rest are commands; all are keyed by `accountId`. | D7. |
| D66 | The extensions: `auth` checks HMAC-SHA-256 bearer tokens and an access list; `tenancy` puts the tenant in front of the routing key and applies a token-bucket rate limit; `seal` wraps an application so that what it stores is encrypted; `sinks` has an in-memory sink and a JSON-lines file sink. | Each is one check slot or one wrapper, and each shows a product how to write its own. |

### Engine details settled while building

| # | Decision | Why |
|---|---|---|
| D67 | A batch has a hard limit, the smaller of what the log takes in one append and 2^28 − 1 bytes, and a soft limit, the smaller of `max_batch_bytes` and half the hard limit. The engine stops taking requests once the batch being built reaches the soft limit; one more record may still be added up to the hard limit. | A batch never fails because it is too big, and a full batch is a signal to the producer, not an error. |
| D68 | A refusal waits for nothing but its turn in the queue of outcomes. | It says nothing about the state, so it cannot reveal an undurable fact. |
| D69 | A stopped engine still takes requests, and refuses each with `Stopped`. | The driver keeps draining its queue, so no caller waits for a partition that will never answer. |
| D70 | Every request gets exactly one answer, also across a stop. An answer that was not yet durable becomes `Refused(Stopped)`; a lag notice that was not yet durable becomes `Ended`; every subscription in place gets one `Outcome::Ended` notice. This replaces what D53 implied, that subscribers of a stopped partition are told with a refusal. A notice can reach a subscriber whose `Subscribed` never did; it is to be ignored. | Exact accounting at the edge (D82) needs a notice that cannot be mistaken for the answer to a request. |
| D71 | The position in `Outcome::Lagged` is where the subscription ended, not the last item sent. | That is the position a subscriber needs to resume from a query. |
| D72 | A timer whose command produces a record that can never fit is recorded as fired with no facts and counted in `timers_dropped`. | Otherwise it would fire again after every restart. |
| D73 | The reply to a repeated command is decoded on the partition core and returned typed, with `duplicate: true`. | The caller gets the same thing both times, whichever edge it came through. |
| D74 | The sink follower delivers every record, also one with no facts. Delivery is at least once. | The sink's position keeps up with the log, so the log can be released. |
| D75 | The view follower writes nothing for records that change nothing in the view, but commits its checkpoint once it is 4096 records behind. | No write per record for views that ignore most facts, and the log can still be released. |
| D76 | `Engine::halt(reason)` stops an engine from outside. The runtime uses it when the application panics and when shutdown gives up waiting for the disk. | Both leave state that cannot be trusted, and a stop is the one path that answers everyone. |
| D77 | The request queue can be closed by its receiver. A closed queue refuses new requests, and closing hands over what is left so it can be answered. | Shutdown loses no request: each is answered by the engine or refused with `ShuttingDown`. |
| D78 | When two engines write one log, the one that finds the log somewhere it did not put it stops. | A second writer is detected rather than allowed to interleave records. |
| D79 | The copy of a partition that snapshots are taken from starts from what is on disk, never from the live partition, and releases no log until it has saved a snapshot of its own. | A copy of the live partition could claim a snapshot that does not exist, and the log would be released past what can be rebuilt. |

### The runtime, as built

| # | Decision | Why |
|---|---|---|
| D80 | An embedded caller gets a `Call<T>`: a future for any executor that also has a blocking `wait`, which spins briefly and then sleeps. If the partition goes away without answering, the call resolves to `Refused(Internal)`. | No async runtime is imposed on the embedding program, and no call can hang. |
| D81 | An embedded subscription is a bounded buffer (`subscription_buffer`, 1024 by default). An item that does not fit ends the subscription with `Lagged`. Dropping the subscription ends it. | Fixed rule 7: a reader that stops reading costs a bounded amount of memory. |
| D82 | An edge port's queue keeps half its room for answers, and a port takes a request only while fewer than half its capacity are outstanding, so an answer always fits. An item for a subscriber is queued only while the other half has room for it and for one more item per partition; otherwise that subscription ends with `Lagged`, items the engine already produced for it are dropped, and nothing follows the gap. Notices that do not fit go to a side list bounded by the number of subscriptions. `edge_queue` must be at least four times the number of partitions plus one. | A partition core never waits for an edge and never drops an answer; only an edge that is not keeping up loses subscriptions. |
| D83 | A sleeper sets its flag, fences and looks at its queue again; a producer queues, fences and looks at the flag. An idle partition spins 2000 turns, then parks until woken, until its next timer, or for at most 50 ms; while a write is on its way to the disk it naps 50 µs at a time. This refines D57. | Microsecond hand-off without a lost wake-up. The disk does not wake the partition yet; a completion wake-up is the next improvement. |
| D84 | Each turn of a partition runs inside `catch_unwind`. A panic in the application halts that partition with the panic text, the request being decided is answered `Internal`, every later request is refused `Stopped`, and other partitions carry on. | One bad command cannot take the process down or leave callers waiting. |
| D85 | Shutdown refuses everything still queued with `ShuttingDown`, waits up to `shutdown_grace` (5 s) for the write in flight, ends every subscription with `Ended(ShuttingDown)`, lets the followers catch up within the same grace and saves a final snapshot of each partition. | A clean stop answers everyone, keeps what it acknowledged and starts fast next time. |
| D86 | Storage is a trait that gives each partition its log and snapshot store. `DirStorage` lays a directory out as `p0000/log` and `p0000/snap` and records the number of partitions in a `partitions` file; opening it with another number is refused. `memory()` uses the simulated disk with zero latency. | Keys are routed by a hash and the partition count, so a changed count would send keys to partitions without their history. |
| D87 | Followers run on a configurable number of threads (one by default), each taking its partitions in turn. This replaces D58's one follower thread per partition. A failing follower is retried after 100 ms and shown in `health()`. The log is released, through the snapshot copy, up to what every follower has settled; without snapshots it is never released. | Followers are rarely the bottleneck, and threads are not free. |
| D88 | Blob work runs on one worker thread with a bounded queue (1024 jobs). Blobs are loaded whole, up to `max_blob` (64 MiB). Without a blob store, blob requests are refused `Unsupported`. | No partition or edge core ever touches a blob file. |
| D89 | A view has one store per partition and is read through `Handle::view(name)`. It is eventually consistent; reading one's own write means waiting until its checkpoint reaches the position the command was accepted at. | Views follow the log (D58) and never slow the partition. |
| D90 | Records are stamped with the system's wall clock. `Builder::clock` replaces it. | Timers fire in real time; tests can use a clock of their own. |
| D91 | A runtime gives out at most `max_edges` (64) edge ports over its life and never reuses an id. | An outcome for a dropped port can never reach a new one. |
| D92 | Hooks are made per partition by `Builder::hooks`. `Runtime` and `Handle` do not carry the hooks type. | The types callers handle stay simple. |
| D93 | Defaults: `request_queue` 16 384, `edge_queue` 65 536, `subscription_buffer` 1024, `intake_burst` 1024, `spin` 2000, `max_sleep` 50 ms, `snapshot_every` 100 000 records, a snapshot at shutdown, one follower thread, `follower_idle` 1 ms, `blob_queue` 1024, `max_blob` 64 MiB, `shutdown_grace` 5 s. | Sized for a server; tests and embedded programs set their own. |
| D94 | A query that asks to see at least a position from another partition is refused `BadMessage` before it is queued. | Positions are comparable only within a partition. |

### The gateway, as built

| # | Decision | Why |
|---|---|---|
| D95 | The gateway takes a message through fixed steps, in this order: size limits; the early-data rule; the connection's own bookkeeping (its subscriptions and its requests in flight); principal and tenant cleared, then the checks; a position to read after must come from the partition that owns the key; the backend. The first step that says no answers the message, and nothing after it runs. | The cheapest refusals come first, and no check ever sees a principal or tenant the client wrote itself. |
| D96 | Limits per message: name 256 bytes, key 1 KiB, payload 1 MiB, credential 8 KiB, blob 64 MiB. Over a limit is `TooLarge`. | Gateway fixed rule 5. |
| D97 | Per connection: at most 1024 subscriptions (one more is `RateLimited`) and 4096 requests in flight (one more is `Overloaded`, retry after 1 ms). A subscribe that reuses the id of a subscription the connection holds is `BadMessage`. | A connection costs a bounded amount, whatever its client does. |
| D98 | An unsubscribe must name a subscription the connection holds, with its key. An unknown one is `NotFound`, a wrong key or a second unsubscribe is `BadMessage`. An unsubscribe for a held subscription skips the checks and the in-flight limit. | Letting go must always be possible, also for a client whose credential has since expired. |
| D99 | Pushes and lag notices for a subscription the connection does not hold are dropped. A subscription the server ends (`Ended`) becomes one refusal of the subscribe, and anything after it is dropped. When a connection closes, each of its subscriptions is dropped through the backend; nothing is answered. | Exactly one final answer per subscribe (D70), and nothing is held for a connection that has gone. |

### The server, as built

| # | Decision | Why |
|---|---|---|
| D100 | A server runs `edges` edge threads (one by default). Each has its own `mio` poll, its own edge port and its own gateway, and takes connections from every TCP listener through its own copy of the listening socket. A connection stays on the edge that accepted it. Connection ids carry the edge's index in bits 48 and up. | No lock and no hand-off between edge threads; the kernel spreads connections. |
| D101 | The edge loop never blocks while it has work: it sleeps in the poll only after telling its port it is about to (D83), and the port's waker is the poll's waker. Each turn it accepts, delivers up to 4096 outcomes, fires deadlines, then serves each ready connection up to four rounds of read, drive and write, reading at most 256 KiB per connection per turn. | Microsecond hand-off from partition to socket, and one busy connection cannot starve the rest. |
| D102 | Decoding of commands and queries, and encoding of replies, happen on the edge thread. A codec error is `BadMessage` with its text; `CodecError::unsupported()` is `Unsupported`. A signal's name does not reach the application, and the `duplicate` flag of a repeated command is not shown to clients. | The partition core spends its time deciding, not parsing. |
| D103 | The plain HTTP listener tells HTTP/2 prior knowledge from HTTP/1.1 by the first four bytes (`PRI `). Over TLS the protocol is chosen by ALPN when the handshake completes: `h2` once the HTTP/2 carrier is linked in, `http/1.1`, and `zr1` for the native protocol. Early data is off for TLS over TCP. | Replayed early data cannot complete a handshake, so it buys nothing over TCP; HTTP/3 is the path for 0-RTT. |
| D104 | Over `max_connections` (100 000 per edge thread), a new connection is accepted and closed at once. Running out of descriptors pauses accepting for 10 ms. A connection that has not chosen a protocol within `handshake_timeout` (10 s) is dropped. | The listen queue never fills with connections nobody will serve, and the loop never spins on a failing accept. |
| D105 | `GET /healthz` answers 200 while no partition has stopped and 503 once one has, with `{"status":"ok"|"degraded"|"stopped","partitions":N,"stopped":[…],"followers":[…]}` and `cache-control: no-store`. It is asked before every other binding. | A load balancer can take a node out the moment a partition stops. |
| D106 | Shutdown stops the server before the runtime. The server stops accepting, closes each connection once nothing it asked is still on its way and its output is written, and drops what is left after `shutdown_grace` (5 s). A closing connection gets `linger` (10 s) to be written out. | Answers already decided still reach their clients. |
| D107 | HTTP/1.1: a client that ends its side while a response streams ends that exchange; the handler is told the stream closed and the connection closes once what is queued is sent. Until the response ends, up to a request head's worth of what the client sends is held for the next exchange. This changes the carrier's rule of reading nothing while a response is pending. | A stream of events has no end of its own. Without this, a client that has gone keeps its subscription until a keep-alive write fails, up to 30 s later. Go's server does the same. |
| D108 | Known gaps in v1: HTTP/2 connections get no GOAWAY at shutdown, because carriers have no drain call; QUIC is served by edge thread 0 only. | Recorded so they are fixed on purpose rather than discovered. |
| D109 | Carriers have a `shutdown` call that by default says the protocol cannot announce one. The native protocol sends GOAWAY with `ShuttingDown`. HTTP/3 sends GOAWAY and carries the open exchanges through. For every other protocol the server closes the connection. The server makes the call on a connection once nothing it asked for is still on its way. This narrows D108: a carrier that implements the call needs no drain of its own. | A client should know a shutdown from a failure, so it retries elsewhere at once instead of treating the server as broken. |

### Packaging

| # | Decision | Why |
|---|---|---|
| D110 | The `zero-rs` crate re-exports each crate of the workspace as a module, with the application contract and the runtime at its root and a `prelude`. Every network crate is behind a feature. No feature is on by default; `full` turns on everything. | Embedded first (O2): an embedded program builds no TLS, sockets or protocols. |
| D111 | The benchmarks measure each command from when it was sent until it was answered. In the open loop, the measurement starts from when the command was due, so a stall counts against every command it delays. Results go into a histogram and are reported as percentiles. `zr-ledger` serves the sample ledger over every protocol, to try outside clients against. | Averages hide tails. A closed loop alone hides queueing, because a stalled caller stops sending. |

### The server, continued

| # | Decision | Why |
|---|---|---|
| D112 | Edge readiness is edge-triggered. When a link is too full to read, the edge stops reading the socket; once the carrier makes room, the edge reads again in the same turn. | The poll reports readiness once. Waiting for another event would stall a client that sends far ahead of reading its answers. |

### HTTP/2 and the client's form of a reply

| # | Decision | Why |
|---|---|---|
| D113 | HTTP/2 runs on the edge like any other carrier. A plain HTTP listener serves it by prior knowledge, recognised by the first bytes (D103). TLS offers ALPN in the order `h2`, `http/1.1`, `zr1`. The carrier sends GOAWAY at shutdown (D109). | HTTP/2 is preferred wherever the client supports it, and HTTP/1.1 remains for clients that do not. |
| D114 | `App` has a defaulted `encode_client_reply`: the form of a reply sent over the network. By default it is what `encode_reply` writes for the log. `Sealed` forwards it to the wrapped application, so clients get replies in the clear while the log keeps them sealed. This also holds for a repeated command, whose reply comes back from the log. | Without it, server mode sent clients what the log keeps, which for a sealed application is ciphertext. |

### Found by the simulator

| # | Decision | Why |
|---|---|---|
| D115 | A batch header that straddles a sector boundary, with one of its two parts all zero, counts as torn only if both checks pass: (1) when the body length survived, everything after the batch is zero; (2) in every case, no valid batch header that continues the log appears anywhere later in the segment, at any byte offset. Otherwise it is damage, and opening the log fails. This corrects the earlier rule, which cut such a header off with no check. | One damaged byte at a sector boundary made the log cut off records that had been acknowledged. Nothing written after the last write can exist, so a later batch proves the log went on. |
| D116 | When a partition stops, its subscribers are told in key order, and within a key in the order they subscribed. A notice that a subscription ended, held back for durability, stays a notice, re-made with the `Stopped` refusal. | The same calls must give the same outcomes (fixed rule 8), and a subscriber with no request waiting must never be sent an answer. |
| D117 | On the simulated disk, a write in flight belongs to the handle that began it. A handle dropped with one in flight leaves it to the system, as a process that exits does: the sync is done if its time had come, and abandoned if not. Either way the file is free for the next handle. | A restart without a crash left the file blocked for every later handle, which made the partition stop at its first append. |
| D118 | The log's segment reader keeps its buffer at the largest length it has needed, and tracks how much of it is valid. A refill does not clear it again. Read-ahead starts at 4 KiB after the reader starts or is invalidated, and doubles up to 256 KiB while reading goes on. It never reads past the end of the segment. | Every refill used to zero 256 KiB, and a follower refills once per batch it is woken for: 85% of a simulator run went there. A follower at the tail now reads a few KiB. A replay still reads in large steps. The log's tests went from 10 s to under 1 s. |

### HTTP/3 in server mode

| # | Decision | Why |
|---|---|---|
| D119 | HTTP/3 is served by the first edge thread. For each HTTP/3 listener it holds the UDP socket and one QUIC endpoint, which holds every connection made through that socket. The other edges serve TCP only. | A QUIC connection is known by its connection IDs and may change address, so the kernel cannot spread its datagrams across threads. Steering by connection ID, which would let several edges share a port, is left for later. |
| D120 | HTTP/3 has its own TLS configuration: ALPN `h3` only, and early data (0-RTT) on. The gateway lets early data through only for requests that are safe to repeat; anything else is answered 425 (gateway fixed rule 4). TLS over TCP keeps early data off (D103). | QUIC's 0-RTT saves a round trip on every resumed connection. The rule that makes it safe sits in the gateway, the same for every protocol. |
| D121 | When there is an HTTP/3 listener and `advertise_h3` is on, HTTP/1.1 and HTTP/2 responses carry `alt-svc: h3=":port"; ma=86400` with the first HTTP/3 listener's port, unless `alt_svc` was set by hand. | This is how a browser learns that HTTP/3 is there: HTTP/3 by default, falling back to what the client supports. |
| D122 | A datagram the UDP socket refuses for lack of room is kept, and nothing more is asked of the endpoint until the socket says it can take more. A datagram that cannot be sent at all is dropped, and QUIC treats it as a loss. Datagrams are read and sent without ECN marks and without the address they arrived on, which `mio` does not give. | Waiting for room keeps a full socket from turning into a burst of losses. ECN and the arrival address would need `recvmsg` with control messages: later work. |
| D123 | At shutdown, a new HTTP/3 connection is closed at once. Each connection with nothing in flight is sent GOAWAY by its carrier, which closes it with `H3_NO_ERROR` once its open requests are done. It is removed when its endpoint reports it drained. When the linger or the grace runs out, it is closed on the spot. | The same as TCP: answers already decided still reach their clients. A client that went away without acknowledging what it was sent is held until the transport's close linger runs out, so shutdown can wait out the full grace for it. |

### Toolchain

| # | Decision | Why |
|---|---|---|
| D124 | The minimum Rust version is 1.100, the stable release the code is built and tested with, on macOS and in the Linux container. It was 1.85, and it moves only with a release. | 1.85 was no longer true: the code uses let-chains, which need 1.88. A minimum that is not tested is not a promise. 1.100 also has the `Allocator` trait on stable (`std::alloc::Allocator`, `Vec::with_capacity_in`). Buffers on the hot path can take an allocator of their own where a measurement shows that allocation costs. |


### MQTT, SMTP and JMAP, as built

| # | Decision | Why |
|---|---|---|
| D125 | MQTT at QoS 1 acknowledges a command the application rejected: 3.1.1 has no way to report a rejection. A refusal that would come again (unauthorized, forbidden, too large, bad message, unsupported, not found) closes the connection, at QoS 0 as well. A subscription asking for QoS 1 or 2 is granted 1, while pushes go out at QoS 0. A QoS 1 publish whose packet id is still waiting is taken for a repeat and dropped. MQTT keeps the default of `Carrier::shutdown`: the owner closes. | The protocol gives a server no packet to say no, and none to say it is going away. Closing is the only honest answer to a refusal that would repeat, and a retransmitted publish must not be decided twice. |
| D126 | SMTP reads its syntax literally (no space around the colon, angle brackets required, nothing after DATA, RSET or QUIT), with two leniencies: text after the HELO/EHLO name is ignored, and HELO takes an address literal. Only CRLF ends a line. Every reply except the greeting, the HELO/EHLO replies and 354 carries an enhanced status code. Output waiting for one connection is capped at 4 KiB, since no command is read while a reply waits. At shutdown, an idle SMTP connection is sent `421 4.3.2` and closed (RFC 5321 section 3.8); a message the gateway already has is answered first. | Strict parsing keeps the parser small and bounded (gateway fixed rule 5), and the two leniencies are what real clients send. A server that closes must say 421 first. |
| D127 | JMAP checks a request as a whole before any of its calls is made, in this order: size, content type, UTF-8, JSON, shape, capability, number of calls. A wrong content type is `notJSON`; a missing one is read as JSON. The Session resource is the same for everyone and is served without a credential. Over HTTP, a body larger than `maxSizeRequest` is answered 413 by the HTTP layer before the binding sees it. | No call is made for a request that is wrong. The Session resource holds no account data in 0.2, and the HTTP layer already bounds every body. |
| D128 | A JMAP call whose arguments the application could not decode (`Refused` as a bad message) is answered `invalidArguments`, not `serverFail`. | RFC 8620 section 3.6.2: `invalidArguments` is for arguments of the wrong type or missing, which is what a failed decoding is. `serverFail` would tell the client the fault was the server's. |
| D129 | JMAP is mounted by the product, with `Server::builder(..).binding(Arc::new(JmapBinding::new(config)))`, and is served on every HTTP version the server has. The sample ledger is not a JMAP application, since its payloads are plain numbers; the server's tests put JMAP in front of a small application whose arguments, replies and answers are JSON. | A binding is a wire format only (gateway fixed rule 1): what the methods mean, and the JSON they take, belong to the application. |

### Measuring and lints

| # | Decision | Why |
|---|---|---|
| D130 | `zr-bench allocs` counts the heap allocations made per command, on every thread, with a counting global allocator that is switched on only for that run. The count includes the benchmark's own allocation of each command's key. | Before a buffer is given an allocator of its own (D124), the cost has to be seen. A counter that is off costs one load of a flag that never changes. |
| D131 | Clippy is clean on every crate. Four lints are allowed where they are, each with its reason in the code: `should_implement_trait` on `Subscription::next`, which returns a future as `StreamExt::next` does; `result_large_err` on the internal `send`, which hands the request back whole so its caller can be answered, where boxing would allocate on every refusal; `len_without_is_empty` on `File`, whose length is a fallible query; and `type_complexity` on the log's visitor, which is spelled out for implementations to copy. | Each lint is right in general and wrong in that place. Saying why next to the code keeps the next reader from undoing it. |

### Found by the simulator, continued

| # | Decision | Why |
|---|---|---|
| D132 | Zeros where a batch header should be are the end of the log only if no batch that goes on from it follows them in the last segment. Zeros where a segment's header should be mean a segment never written only if no batch follows them in that file. Otherwise the open fails as corrupt, and nothing is cut off or removed. Opening reads the data past the end once, as it did before, and searches it for a batch header only when it holds something other than zeros. A prepared segment that was never used is now read once at open, to see that it holds nothing but zeros. | Found by the simulator: a lost sector in the middle of the last segment, or its first sector, made the open drop acknowledged records without an error and then wipe them. A crash cannot leave a whole batch after the zeros. One append is in flight at a time, as one write, and its header is where the zeros are; a segment's header goes out in the same write as its first batch. The same reasoning as D115. |
| D133 | Every open writes zeros from the end of the log to the end of the last segment, whatever reading that stretch shows, and then syncs. Before, it wrote zeros only over what reading showed as data. GUARANTEES listed the consequence as a case that refuses to open; it is now fixed instead. The cost is a write of what is left of the last segment at each open, up to `segment_size`, which is 64 MiB by default: of the same order as preparing the spare segment, which every open already does. | Found by the simulator's soak: an open whose sync failed left its zeros in the cache and the rest of an unfinished batch on the disk. The next open read zeros, wrote nothing, and took the tail for clean; after a crash, the log reported damage and never opened again, although every acknowledged record was whole. The same reasoning as rewriting the last batch at open: a sync alone does not write what the kernel no longer counts as unwritten. An unfinished batch can reach the end of the segment, because a batch is bounded only by the segment, so no shorter stretch is safe. |

### The simulator, as built

| # | Decision | Why |
|---|---|---|
| D134 | The simulator's check keeps its own copy of every record handed to the log and compares byte for byte, and it reads what is durable from the real log below any wrapper, never from the engine. It holds seven rules: nothing released before it is durable (`Early`), nothing acknowledged lost (`Lost`), nothing invented (`Invented`), replays and snapshots agree with the live state (`Diverged`), nothing decided twice (`Duplicate`), one answer per request (`Answers`), and a stopped engine only refuses and leaves the disk alone (`Stopped`). Tests put a log that reports success before its sync, and an engine that does not wait for the log, under the same check, and require it to fail at every seed. | A check that trusts what it checks proves nothing. Showing that it catches a broken log is what makes a passing run mean something. |
| D135 | One seed reproduces a whole run: the same seed gives the same transcript, byte for byte. `ZR_SIM_SEED` runs one seed in any scenario; `ZR_SIM_SEEDS` and `ZR_SIM_STEPS` size the soak, which runs every seed and lists all that fail. The default soak is 800 seeds of 400 steps, the smallest round size that covers the seeds behind D133, about 15 s. Larger runs (4000 × 600 and 10000 × 500) found nothing more. | A failure that cannot be repeated cannot be fixed. The default has to be cheap enough to run on every change and large enough to keep the faults found so far found. |

### The transport, as built

| # | Decision | Why |
|---|---|---|
| D136 | A QUIC connection in its closing wait is given up when the peer has acknowledged nothing for `close_linger_idle` (3 s), within the total bound `close_linger` (10 s). The wait applies to every close code and waits only for finished streams to be acknowledged. This shortens what D123 says about a client that went away: it is held 3 to 4 s, not 10. | A close right after an answer must not cut the answer off, but a peer that vanished should not hold a connection slot, or a server's shutdown, for the whole bound. Setting the two equal restores the old wait. |
| D137 | A QUIC server connection is handed out as soon as ALPN and SNI are known, before the handshake completes, and `in_early_data()` turns false when it completes (RFC 8470). The seed given to an endpoint drives the QUIC library's random numbers only: TLS randomness and connection ids stay random, so runs repeat in behaviour, not byte for byte. The peer's stream count is capped at 65 536 of each kind. Retry (address validation), QUIC datagrams and path MTU discovery are not built in 0.2. | Early data needs the connection before the handshake ends. Cryptographic randomness must not come from a seed. The library allocates for every stream it allows. |
| D138 | TLS over TCP sends early data as one record of at most half the allowance, and session tickets are single use, from a cache of 4096. TLS and QUIC take separate results of `server_config()`. | Single-use tickets limit what a replayed ticket can do. A configuration shared between TLS and QUIC would carry the wrong ALPN and early-data setting for one of them. |

### Lints and format, continued

| # | Decision | Why |
|---|---|---|
| D139 | This extends D131. Clippy is clean on every crate, every target and every feature, and one more lint is allowed with its reason: `large_enum_variant` on `WsAction`, which lives for one call, where boxing the message would allocate for every one sent. The whole workspace is formatted with rustfmt's defaults (edition 2024 style), with no configuration file. | One format for every crate, the one most Rust readers know. |

### HTTP/2 conformance

| # | Decision | Why |
|---|---|---|
| D140 | h2spec 2.6.0 against the sample server: over TLS 145 of 146 cases pass and none fail; 6.9.2/2 is skipped, because it needs an answer longer than the window it sets. Over cleartext 144 pass and one fails, 3.5/2: bytes that do not begin `PRI ` are HTTP/1.1 by D103, so its invalid preface is answered as a bad HTTP/1.1 request, a 400 and a close, which h2spec reads as a frame. A preface that begins `PRI ` and goes wrong is answered with GOAWAY and PROTOCOL_ERROR, as the case asks. This stays. | A port that serves both versions must take what is not the HTTP/2 preface for HTTP/1.1. Over TLS, where ALPN has said `h2`, the case passes. |
| D141 | An HTTP/2 shutdown sends one GOAWAY, naming the last stream taken on, and no PING. A stream the client opened before it saw the GOAWAY is not served, and the GOAWAY tells the client it is safe to send it again (RFC 9113 section 6.8). A PING that arrives while the connection drains is answered. The two-step shutdown (a GOAWAY naming 2^31-1, a PING, then the final GOAWAY) would spare clients those retries; it is not built in 0.2. | One GOAWAY is always correct and needs no round trip. The two-step form only saves retries. |

### Measured

| # | Decision | Why |
|---|---|---|
| D142 | Benchmarks are run natively, on a release build, with `zr-bench`, and recorded in `docs/BENCHMARKS.md` with the machine, the build, the background load and the output of every run. On macOS a full flush (`F_FULLFSYNC`) empties the cache of the whole drive, so the flushes of several partitions wait for one another: under a closed load of 256 commands, one partition accepted about 28 600 commands/s, two about 14 700 and four about 12 100. Under an open load the batches grow instead, and four partitions accepted 995 005 commands/s at a median of 24 ms. The default stays four partitions with full flushes. Apple documents that a full flush also persists what was `fsync`ed on the same device before it, so the partitions could each `fsync` and share one full flush; that is not built in 0.2, because it couples the partitions' acknowledgements, and a failed shared flush would have to stop every partition that waited on it (rule 2). The simulator would have to model a shared flush first. | Numbers that cannot be traced to a build, a machine and a command are not evidence. The shared flush is the largest gain found, but it changes the path every acknowledgement takes. |
| D143 | The open loop of `zr-bench` keeps one queue of waiting calls per partition and looks only at the fronts, since answers come back in order within a partition; a call answered at once, as a refusal at the door is, is taken at once. Before, it scanned every waiting call on every pass, and with hundreds of thousands waiting it fell behind its own rate and then sent in bursts: at 1 000 000/s with full flushes it reported a median of 268 ms and 100 231 refusals, where the log, measured again, accepted every command at a median of 24 ms. `zr-bench` also counts the commands it does not see accepted by their refusal code. | A load generator must not become the thing it measures. |

### Checked against the design page

| # | Decision | Why |
|---|---|---|
| D144 | No fuzz targets are built in this version. Each parser is tested in the normal suite with malformed input instead: cut short, split across reads, or replaced by seeded random bytes, in `wire`, `gateway`, `transport`, `h1`, `h2`, `h3`, `hcodec`, `web`, `mqtt`, `smtp` and `jmap`. This changes the design's rule that every parser has a fuzz target. | These tests run on the stable toolchain in every test run; cargo-fuzz needs a nightly toolchain and a build of its own. What they do not give is a search guided by coverage, which fuzz targets would add next. |
| D145 | This refines D10. The benchmark binary `zr-bench` holds the only `unsafe` code outside `base` and `io`: the counting allocator of D130, because `GlobalAlloc` can only be implemented unsafely. Every library crate other than `base` and `io` keeps `#![forbid(unsafe_code)]`. | The allocator passes every call to the system allocator unchanged, and no library contains it. |
| D146 | The server does not count connections or requests per protocol version, and does not publish the gateway's counts (`GatewayStats`), in this version. `GET /healthz` says only whether a partition has stopped (D105). | Publishing counts needs a metrics interface for the server, which is not designed yet. The design's aim of knowing the real share of HTTP/3 waits for it. |

### From the review of 0.2.0

Decisions taken on the findings of an outside review of 0.2.0. Each names the finding it answers.

| # | Decision | Why |
|---|---|---|
| D147 | A reply larger than `idem_bytes` is not remembered, and nothing else is forgotten to make room for it. An older entry for the same key goes, since it would be stale. Before, such a reply emptied the whole table, its own entry included (BUG-04). | One large reply must not take away the protection of every other recent command on its partition. Keeping it would break the bound, and refusing its repeats would need a new kind of entry in the snapshot. |
| D148 | An unsubscribe counts as a request in flight from when the gateway takes it until it is answered, as every other request does. It is taken even when the connection is at `max_in_flight`, so a client can always end a subscription, and the count stays under `max_in_flight + max_subscriptions`. Before, it was not counted but its answer was, so each subscribe and unsubscribe took one off the count of the connection's other requests (BUG-03). | Every answer takes one off the count, so every request must add one. Refusing an unsubscribe at the limit would keep pushing to a client that has asked to stop. |
| D149 | The gateway keeps both keys of a subscription: the one the client sent and the one the checks made of it (a tenant check puts the tenant in front). An unsubscribe is matched against the key the client sent and routed by the other. Pushes and lag notices name the key the client sent, so `Gateway::outgoing` now takes the outbound mutably to put it back. A closed connection's subscriptions are dropped by the routed key. Before, with tenant isolation on, every unsubscribe was refused and every push named the tenant (BUG-02). | A client knows only the key it sent. The tenant check stays the one place that knows how keys are rewritten; the gateway only remembers what came of each key. |
| D150 | A drop of a subscription that finds its partition's queue full is kept by the edge port and sent again from each poll until the queue takes it. It is given up only when the partition has stopped. A carrier whose stream or connection has gone, and whose unsubscribe the gateway refuses, lets the subscription go with the new `Dispatch::drop_subscription`, which is never refused. Before, both were lost and the engine kept pushing to the subscription (BUG-06). | A lost drop leaves a subscriber that costs a copy of every fact on its key until the edge queue overflows. The kept drops are bounded by the subscriptions the edge's connections can hold. |
| D151 | A request to store or load a blob passes the gateway's checks. The carrier hands the gateway a message made with `Message::store_blob` or `Message::load_blob` that carries the request's credential and early-data mark. The checks see a command named `zr.blob.store` or a query named `zr.blob.load`, with no key and no payload, after principal and tenant are cleared. The native protocol's `STORE_BLOB` and `LOAD_BLOB` frames carry a credential, and the HTTP binding passes the bearer token. SMTP stores mail with no credential, as it submits its command (D64). Before, blob requests met only the size limits and the in-flight limit, so anyone who could reach a listener could fill the disk and read any blob whose name they knew (BUG-01, SEC-01). | As messages to the checks, blob requests meet authentication, the ACL and rate limits with no new check interface. The frames change in place: no release has carried the old layout. An ACL that denies by default now denies blob requests unless a rule covers their names. |
| D152 | The early-data rule lets blob requests through. This differs from the review's advice to refuse a store in early data (BUG-01). | A blob is named by its content, and storing bytes that are already held writes nothing new, so a replayed store has the effect of one store: the rule's own test of what is safe to repeat. A load is a read. The checks still run on a replay. |
| D153 | Blobs are not kept apart by tenant in this version. A blob's name works as a capability: whoever knows it, and passes the checks for `zr.blob.load`, can read it. The same bytes stored by two tenants are held once, so a client that can guess some content can learn whether it is held by asking for it by its hash. An application that must keep tenants apart can refuse `zr.blob.load` to clients and serve blobs through its own queries (SEC-01). | Keeping blobs apart needs the tenant in the blob store's interface and in its layout on disk (D17), and a choice between sharing and separate copies that is the application's to make. |
| D154 | The idempotency table holds the routing key of each command it remembers and compares it on every lookup; the hash of the routing key only says where an entry is filed. Of two commands with the same idempotency key under routing keys that differ but have the same hash, the first is remembered and the second is not while the first is held, so a repeat of the second is decided again. The routing key counts against `idem_bytes`. Snapshots hold the routing key in place of its hash, and their version goes from 1 to 2; a version 1 snapshot is refused as not of this version. Before, the two commands shared one entry, and the second got the first's reply without being decided (SEC-03). | A reply must only ever answer the command it was decided for. Keeping both colliding commands would need more than one entry in a place, on the hot path, for a case that needs the same idempotency key under two routing keys with one hash: about one chance in 2^64 per pair, so in practice only a client that builds it against itself. No release has carried version 1 snapshots. |
| D155 | `hash64`, which places routing keys on partitions, stays as it is, and so does the hash of an `idempotency-key` header that is not 32 hex digits. This differs from the review's advice to replace both with SipHash (SEC-03). | Every message with the same key goes to one partition, so a client can always load one partition by using one key, whatever the hash; with any hash the client can also know, finding more keys for one partition takes a few tries each. The defence against one client loading a partition is the rate limit. `hash64` is part of the format on disk. Colliding with someone else's `idempotency-key` header needs that header, and whoever has it can send it as it is. |
| D156 | The engine keeps releasing outcomes in the order it produced them, so a refusal or the reply to a repeat waits for the outcomes ahead of it, and a `Strict` query waits until what was decided before it is durable. This differs from the review's advice to release such refusals and replies ahead of the rest and to keep a committed copy of the state for queries (BUG-08). | The order is load-bearing: after cutting a lagging subscription, the runtime counts outcomes off as they are released (`Cut::left`) to know when the pushes held for that subscription have all gone, so an outcome that overtook them could let a stale push reach the client after its `Lagged`. The wait is bounded by the sync in flight and the batch behind it, and a full queue refuses at the door at once (D143). Queries see what is decided but not yet durable, by design (GUARANTEES); a read of durable state only is what views are for. A second copy of the state would double the memory and the work of every fact, and applying only after the sync would end the batching of many commands into one sync. |
| D157 | The default blob frame limit is 16 MiB, plus the longest credential a blob frame can carry (65,535 bytes), plus 64 bytes: 16 MiB and 65,599 bytes. It was 16 MiB and 64 bytes, which D151 had made too small: with a credential longer than 53 bytes, a blob of 16 MiB no longer fitted its frame. | The limit bounds what a frame may hold in memory; it is not what limits a blob's size, which is the gateway's `max_blob`. A default that refused a full-size blob because of the length of the caller's token would have been a regression of D151. |
| D158 | A refusal comes out of the engine at once, ahead of the outcomes that wait for the log; everything else still comes out in the order it was produced. When the runtime ends a subscription whose edge is not keeping up, the engine discards the items it holds for it (`Engine::cut_subscription`), where before the runtime counted outcomes off until those items had passed. This changes D156, which kept refusals in order and gave as its reason that the runtime's count relied on the order; the count is gone. The stored reply to a repeat still waits under `Strict`, as D156 says: it is an answer, and `Strict` holds every answer that is not a refusal until every record decided before it is durable, which the simulator checks. D156 also named D143 for refusals at the door; D143 is about the benchmark's open loop, and a refusal at the door is the runtime's queue being full (BUG-08). | A refusal says nothing about the state, so holding it back protects nothing, and under load it is the answer that most needs to come back quickly: a client told `Overloaded` a sync late retries a sync late. Discarding the held items of a cut subscription in the engine needs no count, so nothing relies on the order of outcomes any more. It costs a pass over what is held, and only when a subscriber is cut off. |
| D159 | On Linux the log's write and its sync go to io_uring together or not at all. They are queued only into an empty submission queue, so a write never goes in without its sync. What the kernel does not take is never handed to it again: that ring takes nothing more, and waiting for the kernel to let go of a buffer hands it nothing. A write the kernel takes without its sync comes back as a failure once it completes. Before, a submission the kernel refused was made again while it was being given up, which held the partition's thread for a write and a sync on a log that was stopping, and a write taken without its sync waited for the sync for ever (BUG-05). | The log stops on any failed write (fixed rule 2), so a ring that failed once is never needed again. The review proposed making a new ring; never submitting on the old one again has the same effect and nothing that can fail. |
| D160 | `Handle::queued` says roughly how many requests wait in a partition's queue, read from the queue itself without asking the partition. The test of D150 uses it to send commands one at a time until the engine is full before it fills the queue; it had sent them all at once, and when the partition thread ran late it took its share after the queue had filled, leaving room for the drop the test meant to find no room for. On the build server, 48 copies at once failed 83 runs in 144 before and none after. | A stats request waits in the queue like any other request, so it cannot say that an engine is full. The depth of a partition's queue is also the first sign that the partition is falling behind. |
| D161 | The stored reply to a repeat of a command whose record is durable comes out at once, ahead of whatever waits for the log, under `Strict` too. The repeat of a command whose record is not yet durable still waits for it. This changes D158, which held every repeat until every record decided before it was durable. The simulator's early-answer rule now holds a repeat to the position it reports, its first command's, instead of the last position given out when it was asked, and the stop test counts such a repeat as durable. With that, 20,000 seeds of 600 steps pass (BUG-08). | The reply rests on the first command alone and says nothing about what was decided after it, so once that command's record is durable, holding the reply back protects nothing. A client that repeats a command is usually retrying after a timeout, and under load it waited a whole sync for an answer that was ready. |
| D162 | `TokenAuth` keeps its claims and its two refusal texts. Its docs now say that the expiry can be read in the token, that each service should have a secret of its own, and that revocation is done by a check of the product's own placed after `TokenAuth` (SEC-08). | "Expired" is said only once the signature holds, so it tells the holder nothing the token does not already show. With HMAC, anyone who can verify a token can also make one: a shared key with an audience field still lets one service mint tokens for another, and separate keys bind tighter. A shared revocation list would need state across edge cores (D100). This differs from the review's advice to add an audience check and a revocation callback to `TokenAuth`. |
| D163 | `Acl::allow_on` and `Acl::permits_on` let a rule hold on one local port only, and the check uses the port of `ConnInfo::local`. `permits`, which is asked about no port, never matches a rule for one port. The TCP edge drops an accepted connection whose local address it cannot read. | One gateway can serve several listeners, such as a public one and an admin one, and SMTP's clients send no credential, so a server that takes mail must let anyone store a blob and send `smtp.message`; it should do so on the mail port alone (BUG-01, SEC-01). Only the port is compared, since a QUIC listener bound to every address reports that address. Failing closed keeps a rule for one port from opening another. |
| D164 | When the bucket table of a rate limit is full, a new sender takes the place of a bucket that has filled up again. At most eight buckets are looked at, oldest first, and those passed over move to the newest end. If none has filled up, the sender is refused `RateLimited`, with the shortest wait as the hint. With a rate of zero, a bucket that has been drawn from keeps its place for good (SEC-04). | Giving up a full bucket lets nobody off anything, and looking at no more than eight keeps the check O(1). To keep newcomers out, an attacker must keep nearly every bucket drawn down, which means sending about `max_buckets × per_second` admitted messages. This differs from the review's advice to start new buckets at one token once the table is full: that still hands an evicted sender something back each time, and gives an honest newcomer less than its burst. |
| D165 | In the principal scope, a sender without a principal is counted within its tenant by its IPv4 address, or by the first 64 bits of its IPv6 address (an IPv4 address written as IPv6 counts as IPv4). These buckets have a table of their own of the same size, so the scope can hold up to twice `max_buckets`. The tenant scope is unchanged: messages without a tenant share a bucket, as every message of one tenant does (SEC-04). | Before, all senders without a principal shared one bucket, so one of them could starve the rest. With a table of their own, hosts never take the places of principals. One host can take any address in its /64. Senders behind one NAT or proxy share a bucket. The tenant scope bounds what each tenant sends in all; telling senders apart is the principal scope's work. |
| D166 | Rate limits stay per edge core and are not divided between the cores. The docs say what dividing them would cost (SEC-04). | Sharing buckets across cores needs shared state on the hot path (D100). A connection stays on the core that took it, so dividing would hold a client with one connection to a fraction of its limit, while a client with many connections still reached the full rate. This differs from the review's advice to divide the limit across edges automatically. |
| D167 | `CounterNonces::seeded_by_os()` and `Sealed::seeded_by_os(inner, keys)` draw the seed from `ring::rand::SystemRandom`, and return `SeedError` if it cannot be read. `Sealed::new(inner, keys, seed)` stays, and the docs name `seeded_by_os` as the usual way to build one. This is the only randomness the seal draws (SEC-05). | A seed used again after a restart repeats nonces under the same key. Drawing a seed can fail, and `new` cannot report that without changing its signature, and tests that must repeat need a seed they choose. This differs from the review's advice to make the seed from the operating system the default of `Sealed::new(inner, keys)`. |
| D168 | A sealed item stays sealed by itself: nothing ties it to its partition or its position, as the `envelope` docs say under what the seal does not cover (SEC-05). | Tying an item to its position would stop one sealed fact being put where another was, but not items being dropped, nor an old snapshot and the log after it being put back, so it would not make the store safe from a party who can rewrite it. That needs a keyed chain over the log and a record of its head kept outside the store, which is a different design. It would also need what the seal is built to do without: the engine handing positions to the application's codec, which today assigns the position after the facts are encoded, through replay, the followers, the idempotency path and snapshots, and a second envelope version that still opens the first. This differs from the review's advice to bind `(partition, lsn)` into the AAD. |
| D169 | The h3 carrier keeps the count of requests still arriving, and their deadlines in order, up to date as each request moves on. The limit on partial requests, the 408 timer and `next_timeout` no longer look at every open request, and `next_timeout` stays exact. Builds with debug assertions check both against the requests after every drive and delivery (PERF-11). | Every event cost time in proportion to the open requests. On Linux, a byte arriving with 128 requests open went from 544 to 348 ns, and with 1,024 open from 3,454 to 444 ns, before and after alternating eight times. With eight or fewer open the difference is within the noise. |
| D170 | `H2Carrier::forget` stays as it is (PERF-11). | A stream that finishes leaves the send queue before it is forgotten, so the queues are searched only for a stream reset while it waits. They hold at most `max_concurrent_streams` (128 by default), the client's resets and stream errors count against `max_resets` (1,000 in 30 seconds), and the list of closed streams has a fixed length of 256. The flags the review suggests exist already as `Stream::turn`. This differs from the review's advice to skip forgotten streams lazily: ids left in a queue that is not drained, as under backpressure, would need counting and compaction to stay bounded, to save a cost that is bounded already. |
| D171 | `follower_threads` of zero, now the default, means one follower thread for each partition, up to four. The followers of one partition still share a thread (PERF-12). | The default was one thread for the snapshots, views and sinks of every partition, so a follower that was slow, such as a snapshot being synced or a sink that blocks, held up the views and the snapshots of every other partition. With a thread for each partition it holds up only its own. Four bounds the cost at rest, since a follower thread that has caught up wakes every `follower_idle` to look again. The review offered this or threads of their own for sinks; a partition's log is released only past its slowest view and sink, so the second would not let the log go any sooner. |
