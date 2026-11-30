# Guarantees

What zero-rs promises, and where each promise ends. The decisions named here
as `Dn` are in [DECISIONS.md](DECISIONS.md).

## Durability

- **An acknowledgement means the facts are on disk.** A command is answered
  `Accepted` only after the record that holds its facts has been written and
  the sync has returned (fixed rule 1). This holds for every answer that
  could reveal a fact: a rejection, a query answer, the stored reply to a
  repeated command, an item pushed to a subscriber.
- **Only `SyncMode::Full` survives power loss.** It is the default. It uses
  `fdatasync` on Linux and `F_FULLFSYNC` on macOS. `SyncMode::Os` on macOS
  hands the data to the drive without asking it to flush its cache.
- **A log in memory survives nothing.** `Builder::memory()` is for tests and
  benchmarks.
- **A failed write or sync stops the partition.** The sync is never retried
  (fixed rule 2).
  - Everything waiting is answered `Refused(Stopped)`, and so is everything
    after it. `Stopped` means the outcome is unknown: the command may or may
    not be in the log.
  - The other partitions carry on, and `/healthz` reports the stopped one.
  - A restart opens the log again. If the command carried an idempotency
    key, sending it again then says what happened (D41).

## Answers

- **Every request gets exactly one final answer** (D70). This also holds
  when a partition stops and when the runtime shuts down.
  - A request that cannot be answered normally is refused: `Stopped`,
    `ShuttingDown`, or `Internal` when the application panicked.
  - A subscription gets `Subscribed`, then pushes, then one final notice:
    `Unsubscribed`, `Lagged` or a refusal.
  - An unsubscribe is a request like any other and counts against the
    connection until it is answered. It is taken even when the connection
    is at its limit, so a client can always end a subscription (D148).
- **A subscription whose client has gone is let go of.** If its partition's
  queue is full, the drop is kept and sent again until the queue takes it
  (D150).
- **Nothing waits without a bound.** Every queue has a limit. A request that
  does not fit is refused `Overloaded`, with a hint of when to try again
  (fixed rule 7).
- **A refusal is not held back, nor is the repeat of a durable command.** A
  refusal says nothing about the state, and the stored reply to a repeat
  whose first command is durable reveals nothing that is not. Both come out
  at once, ahead of the answers that wait for a sync (D158, D161).

## Order and consistency

- **Within a partition there is one order.** Every record gets the next
  position (LSN), and the facts are applied in that order, live and on
  replay. Partitions are independent, and positions from two partitions
  cannot be compared (D94).
- **A query sees every command its partition has decided,** including ones
  not yet durable. The answer is held back until they are durable.
- **To read a write through another path, pass its position.** A query
  carries `after`: it is answered once its partition has applied that
  position.
- **A subscriber gets every fact for its key, in order,** from its
  `Subscribed` position on. If it falls behind, it is told `Lagged` with the
  position where its subscription ended (D71). It then reads the state at or
  after that position and subscribes again. It never gets a gap without
  being told.
- **Views lag the log, but are never wrong.** A view's checkpoint is written
  in the same write as the changes it covers (fixed rule 5). After a crash,
  no fact is projected twice or skipped. To read your own write in a view,
  wait until its checkpoint reaches your command's position (D89).
- **Sinks get every record at least once,** in order within a partition
  (D74). A sink that remembers its position, like `JsonlSink`, sees each
  record once.

## Idempotency

- **A command with an idempotency key is decided at most once while it is
  remembered.** Sending it again returns the first reply, marked as a
  repeat, also after a restart (D42).
- **A key is scoped to its routing key** (D43). The same idempotency key
  under two routing keys means two commands, and a repeat of one never gets
  the other's reply, even if the two routing keys have the same hash. Of two
  such commands only the first is remembered while it is held (D154).
- **The memory is bounded.** The table holds a limited number of entries
  and bytes, and forgets the oldest first (`idem_entries`, `idem_bytes`; the
  bytes are the replies and their routing keys). A repeat that comes after
  its entry was forgotten is decided again.
- **A reply larger than `idem_bytes` is never remembered,** so a repeat of
  its command is always decided again. Nothing else is forgotten to make
  room for it (D147). A configuration that lowers `idem_bytes` from its
  256 MiB default should keep it at least the longest routing key taken
  plus the longest reply the application gives.
- **Callers who do not trust each other need unguessable keys.** Anyone who
  can send to a routing key, and who knows or guesses an idempotency key used
  with it, gets that command's reply. Use 128 random bits, or put the
  principal into the routing key.
- **A rejected command is not remembered** (D44). Sending it again decides
  it again, against the state as it is then.

## The log on disk

- **A batch is in the log whole or not at all.** It is written with one write
  and checked with two CRC-32C checksums, one over its header and one over
  its body.
- **Damage is reported, never skipped.** Opening the log cuts off a torn
  last batch quietly: it was never acknowledged. Any other damage makes the
  open fail with the position at which it was found.
- What a torn write looks like rests on what disks and file systems
  provide: after a crash, each 512-byte sector a write touched holds the new
  bytes or the old ones, never a mixture. Segments are filled with zeros
  before use, and at every open the rest of the last segment is written with
  zeros again and synced. If that sync fails, the open fails, and the next
  open writes the zeros again, whatever the cache shows (D133).

Three cases cannot be told apart from a torn write:

1. Damage confined to the body of the very last batch looks exactly like a
   torn write, so that batch is cut off. It was the last one written, but
   it may have been acknowledged.
2. Damage to the header of the last batch that zeroes one of the two sectors
   it straddles looks like a header torn at the sector boundary, so that
   batch is cut off too. The same damage to any other batch is reported,
   because the batches after it show that the log went on (D115).
3. Zeros over the header of the last batch, as a lost sector leaves them,
   look like the end of the log, so that batch is cut off as well. Zeros
   anywhere else, a segment's own header included, are reported, because the
   batches after them show that the log went on (D132).


Snapshots and view stores carry checksums of their own. The log is kept from
the snapshot before the newest one, and never released past the slowest view
or sink. A damaged newest snapshot can still be rebuilt from the one before
it (D48).

## The gateway

- **Only a check can say who sent a message.** Principal and tenant are
  cleared before the checks run (D95). Whatever a client writes there is
  ignored.
- **Blob requests pass the checks too** (D151). A store is checked as a
  command named `zr.blob.store`, a load as a query named `zr.blob.load`,
  each with the credential it came with.
- **A blob's name works as a capability.** Blobs are not kept apart by
  tenant: whoever knows a blob's name and passes the checks for
  `zr.blob.load` can read it (D153).
- **A subscription keeps the key the client sent.** A check may change the
  key a subscription is routed by, as the tenant check does. The client
  still ends it with the key it sent, and its pushes name that key (D149).
- **Early data (0-RTT) is taken only for what is safe to repeat:** queries,
  subscriptions, unsubscriptions, commands with an idempotency key, and
  blob loads. Anything else is answered `TooEarly`, which is HTTP 425
  (gateway fixed rule 4), blob stores among them: storing the same bytes
  again holds them once, but each replay would write and read them again
  (D241). Over TLS on TCP, early data is off altogether (D103).
- **Every parser is bounded,** in size, depth and time (gateway fixed rule
  5). Each message is limited too (D96), and so is each connection (D97).
- **A client that stops reading is closed, not buffered for** (gateway fixed
  rule 6). Each protocol bounds the output it holds for one connection.

## What is not promised

- **Partitions are not replicated.** zero-rs 0.2 is one node: a disk that
  is lost takes its partitions' history with it.
- **There are no transactions across partitions.** A command touches one
  partition, the one that owns its routing key.
- **Latency figures are measurements, not promises.** They depend on the
  machine, the disk and the load. `zr-bench` measures them on yours.
