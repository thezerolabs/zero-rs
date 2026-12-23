# Guarantees

What zero-rs promises, and where each promise ends. The decisions named here
as `Dn` are in [DECISIONS.md](DECISIONS.md).

## Durability

- **An acknowledgement means the facts are on disk.** A command is answered
  `Accepted` only after the record that holds its facts has been written and
  the sync has returned (fixed rule 1). This holds for every answer that
  could reveal a fact: a rejection, a query answer, the stored reply to a
  repeated command, an item pushed to a subscriber. Three opt-outs release
  answers before the disk holds the facts: single-node `Durability::Relaxed`
  (`RuntimeConfig.engine.durability = Durability::Relaxed`, D49), a command
  that asked for the weaker promise of "Answers from replicated memory
  (opt-in)", and a subscriber or query that asked for the memory point; see
  those sections.
- **Only `SyncMode::Full` survives power loss.** It is the default. It uses
  `fdatasync` on Linux and `F_FULLFSYNC` on macOS. `SyncMode::Os` on macOS
  hands the data to the drive without asking it to flush its cache.
- **A log in memory survives nothing.** `Builder::memory()` is for tests and
  benchmarks.
- **A failed write or sync stops the partition.** The failed write or sync is
  never re-synced in place (fixed rule 2). Two narrow fresh-file exceptions
  exist: on a single-node WAL segment roll (D202), a failed unwritten spare
  file is removed and prepared once more before stopping on a second failure;
  and on a replica single-batch file or park write (`BatchStore` and
  `SegmentStore` park, D835), a first failed directory sync records
  `doubt.mark` and rewrites, syncs, and renames a fresh `.part` file once
  (counted in `DiskStats::retried`, `Health::dir_sync_retries`, and
  `zr_partition_dir_sync_retries_total`), stopping on a second failure or on
  any failed cut, remove, release, superblock, or segment-unit write.
  - Everything waiting is answered `Refused(Stopped)`, and so is everything
    after it. `Stopped` means the outcome is unknown: the command may or may
    not be in the log.
  - The other partitions carry on, and `/healthz` reports the stopped one.
  - A restart opens the log again. If the command carried an idempotency
    key, sending it again then says what happened (D41).
- **A record that breaks a timer limit with timers `apply` did not declare
  stops the partition** of an application without tables, since the state
  then holds part of the record (D610). The record is refused, and so is
  everything after it, `Stopped`, with a reason that names the limit. What
  was decided before it is written and answered first, and a timer whose
  command it was is recorded as fired, so a restart comes back without it.
  `/healthz` reports the stopped partition. Timers declared in
  `App::apply_timers` are refused before anything is written, without a
  stop.

## Answers

- **Every request gets exactly one final answer** (D70). This also holds
  when a partition stops and when the runtime shuts down.
  - A request that cannot be answered normally is refused: `Stopped`,
    `ShuttingDown`, or `Internal` when the application panicked.
  - A command that was carried out but whose reply is longer than a native
    client takes is answered `Withheld`, with its position and the reply's
    length, never `TooLarge`, which would say nothing was done. A client
    that does not read `Withheld` is refused `Internal`, whose outcome is
    unknown. Sent again with its idempotency key, it gets the same answer.
  - A subscription gets `Subscribed`, then pushes, then one final notice:
    `Unsubscribed`, `Lagged` or a refusal.
  - An unsubscribe is a request like any other and counts against the
    connection until it is answered. It is taken even when the connection
    is at its limit, so a client can always end a subscription (D148).
  - An unsubscribe or a drop that reaches a subscribe before it is admitted,
    as while an application with tables loads the rows `App::admit` reads,
    ends it: the subscribe is refused `NotFound` and the unsubscribe is
    answered `Unsubscribed` after it (D612).
- **A subscription whose client has gone is let go of.** If its partition's
  queue is full, the drop is kept and sent again until the queue takes it
  (D150). With the fair queue or priority admission on, a drop or an
  unsubscribe is not staged behind their bounds: it reaches the engine
  after the subscribe it ends and is never refused for want of room there
  (D596).
- **Nothing waits without a bound.** Every queue has a limit. A request that
  does not fit is refused `Overloaded`, with a hint of when to try again
  (fixed rule 7). A primary whose local archive reaches 95% of
  `archive_local_max` also refuses new commands `Overloaded`, cause
  `archive`, until there is room again (docs/ARCHIVE.md section 5; D592).
- **The counters answer at once, however full a partition's queue is.**
  `Handle::stats`, `Handle::stats_snapshot`, `GET /metrics` and `zr-ctl
  stats` read what each partition and each edge last published, and queue
  nothing (D448, D452). Each figure is exact as of some turn of its
  partition or edge, but the figures are not read together atomically.
  Whoever has had an answer from a partition reads counters that count its
  request. An edge publishes at the end of each turn, so a refusal it writes
  can reach its client a moment before its counters show it.
- **A refusal decided without undurable state is not held back, nor is the
  repeat of a durable command; a refusal that rests on undurable state waits
  for the sync.** Refusals decided at admission, by `App::decide` without
  writing a record, or before reading undurable positions, and the stored reply
  to a repeat whose first command is durable, come out at once, ahead of the
  answers that wait for a sync (D158, D161). Refusals whose verdict or detail
  depends on in-memory state or `assigned` LSN (`no_such_position` on `query`,
  `subscribe`, or `wait_durable`, post-`decide` record or timer limit breaches,
  `App::admit` refusals, and panics in `App::query` or `App::admit`) wait for
  the records decided before them to settle, and become `Stopped` (or
  `NotLeader` on step-down) if that write or sync fails (D848, superseding D68
  and D158 for state-dependent refusals).

## Order and consistency

- **Within a partition there is one order.** Every record gets the next
  position (LSN), and the facts are applied in that order, live and on
  replay. Partitions are independent, and positions from two partitions
  cannot be compared (D94).
- **A query sees every command its partition has decided,** including ones
  not yet durable. Under the default `Durability::Strict`, the answer is held
  back until they are durable; under single-node `Durability::Relaxed` (D49),
  or when the caller asks for the memory point, it is released once decided.
- **To read a write through another path, pass its position.** A query
  carries `after`: it is answered once its partition has applied that
  position.
- **A subscriber gets every fact for its key, in order,** from its
  `Subscribed` position on. If it falls behind, it is told `Lagged` with the
  position where its subscription ended (D71). It then reads the state at or
  after that position and subscribes again. While its connection lasts, it
  never gets a gap without being told. A client that lost its connection
  and subscribes again after the position of the last push it had misses
  no push of a later record and gets none twice; but the pushes of one
  record share its position, and if the connection was lost between two of
  them, the rest of that record's pushes do not come.
- **Views lag the log, but are never wrong.** A view's checkpoint is written
  in the same write as the changes it covers (fixed rule 5). After a crash,
  no fact is projected twice or skipped. To read your own write in a view,
  wait until its checkpoint reaches your command's position (D89).
- **Sinks get every record at least once,** in order within a partition
  (D74). A sink that remembers its position, like `JsonlSink`, sees each
  record once.

## Where a key goes

- **A key's partition is fixed for the life of its data.** It is chosen
  by the number of partitions, the routing seed, and the partition rule
  (`PartitionRule`), and all three are recorded in the file `partitions`
  when the directory is made, in one write, and never change: a runtime
  opened with another number is refused, one opened with another partition
  rule is refused naming both rules, and so is a replica given another seed,
  by name, with the fingerprints of both seeds. Before hashing the placement
  key, the runtime asks `App::route_key(placement_key)` (default `None`) and
  uses any in-range `PartitionId` (`< partitions`) it returns, falling back
  to the seeded or unseeded hash on `None` or an out-of-range id.
  `App::route_key` is **not** recorded in `partitions`, so any override must
  return the same partition for a key across restarts, upgrades, and every
  replica for the life of that key's data (unless the application explicitly
  migrates the key's state between partitions first). If `partitions` is missing
  or is not a regular file in a directory that already holds runtime data
  (`p<NNNN>`, `runs`, or `runs.tmp`), startup refuses with
  `StoreError::Corrupt` without writing a new `partitions` file or drawing a
  new seed (D646). Directories created before
  partition rules existed default to `WholeKey` and keep their `partitions`
  file unchanged. Under `Prefix { separator, fields }` (`fields` in `1..=4`),
  the bytes before the `fields`-th separator (or the whole key when fewer
  separators appear) form the placement key; the gateway refuses an empty
  placement key or one longer than 255 bytes with `BadMessage`, while
  ordering, subscriptions, idempotency entries and timers remain keyed by
  the whole routing key. None of these three settings can be changed in
  place; to change one, the data is copied into a new directory.
- **A new directory of the operating system gets a seed of its own:** 128
  bits from the operating system's randomness, never 0 (`DirStorage::open`,
  `Builder::dir`). If none can be had, the runtime does not start; it never
  falls back to no seed. A key is placed by SipHash-1-3 keyed with a subkey
  of the seed, so that someone who does not know the seed cannot choose
  keys that all go to one partition. The seed is never in a message or a
  log line; a message names it by a fingerprint, a hash of it under a
  label of its own.
- **The key that places keys is told only where the operator says:** a
  native listener named in `ServerConfig::tell_routing` (none by default)
  tells its clients, in the hello, the routing key the seed's subkey places
  keys with, so that a client can send each key to its partition. Whoever
  is told can choose keys that all go to one partition, for as long as the
  data is kept, so name only listeners whose clients you trust. The seed,
  and the key idempotency keys are derived with, are not told and cannot be
  worked out from it. Every native client is told the number of
  partitions. The native server hello does not communicate `App::route_key`
  overrides; a client that routes by hash to a node that does not lead the
  overridden partition receives `Moved` under `CAP_MOVED` (or `Stopped`
  otherwise).
- **Every replica of a group places keys alike:** the group's seed is
  given to each node in its configuration (`GroupConfig::new`), and a node
  never makes one. A node whose disk was lost takes the seed it is given.
  Each link between replicas begins with a hello each way that says the
  cluster, the node, its versions of the peer protocol, and how it places
  keys, by the number of partitions, the seed's fingerprint, and the partition
  rule. Replica link hellos do **not** compare `App::route_key`; every
  replica in a group must run builds and state that return the same
  `App::route_key` answer, because differing overrides silently route the
  same key differently without a link refusal.
  A link whose ends place keys otherwise carries nothing: the node that
  took it answers with its own hello so both ends know why, closes it,
  counts it in `LinkStats::misplaced`, and names the
  peer, by replica and address, and both placements in
  `Health::peers_refused`, which keeps the latest 16; `/healthz` shows only
  how many. So a node given another seed on an empty directory records that
  seed, starts, and is refused by name on every link, and names its peers
  in turn; its directory must be made anew with the group's seed.
- **Without a seed, keys are placed as 0.2.0 placed them,** by `hash64`
  and the remainder of the number of partitions. A data directory of 0.2.0
  keeps no seed: this version places each of its keys where 0.2.0 did, and
  leaves its `partitions` file byte for byte as it was. Storage made with
  `DirStorage::new` or `DirStorage::memory`, for tests and simulations,
  keeps no seed unless it is given one, so that a run places keys the same
  way each time. The limit of no seed: `hash64` is a public function with
  no key, so anyone can compute where a key goes and choose many keys for
  one partition, which then takes every command for them while the others
  wait. A directory exposed to keys that clients choose should have a seed.
- **0.2.0 refuses a directory with a seed** as damage, at its `partitions`
  file, and opens nothing; it never places the keys of a seeded directory
  where the seed did not.

## Resuming a subscription

- **A subscription made with a position resumes after it, with no gap and
  nothing twice.** With `Handle::subscribe_after`, `after` on a zr1 or
  WebSocket subscribe, or `?after=<partition>:<lsn>` or `Last-Event-ID` on
  an event stream, it gets `Subscribed` with that position first, then every
  item published for its key after the position, in log order and once each,
  then the live items (D270, D271).
- **Positions are per record.** The items one record publishes share its
  position, so a resume after it gets none of them again. Signals are not in
  the log and are not caught up on.
- **The history is read on a follower thread,** never on the partition's
  thread, and only once it is durable, under either durability.
- **The application may refuse a subscription or move its start.**
  `App::admit` runs on the partition thread, in order with commands, for
  every subscribe and resume that comes over the network, with the
  principal the checks gave it as its caller. A client the checks let in
  without a credential is judged as the empty caller. Only the embedding
  program's own `Handle::subscribe` and `Handle::subscribe_after` are not
  put to it (D595). With `Admit::Refuse` the client gets the
  application's own refusal in place of `Subscribed`; with `Admit::From` the
  subscription resumes after the position the application names instead of
  the one asked for (D592). `ApplyCtx::end_subscriptions_for` with an empty
  caller ends the network subscriptions judged as the empty caller.
- **A position the key cannot resume after is refused.** One from another
  partition than the key's, or one the partition has not reached, is refused
  `BadMessage`. Past 4,096 catch-ups at once on a partition, a resume is
  refused `Overloaded`. A catch-up counts as a subscription against the
  bound on subscriptions.
- **A catch-up does not hold the log back.** A resume after a position whose
  records the log has released gets `Subscribed` and then, at once, `Lagged`
  at the first position the log holds. If its history is released while it
  is read, it ends with `Lagged` at the later of the last position it was
  sent and the first the log holds.
- **What is published during a catch-up is held for it, within bounds:** at
  most 4,096 items for one subscriber and 64 MiB over all catch-ups of a
  partition. Past either bound, or if it is still more than 64 items behind
  after its history and three more passes, it ends with `Lagged` at the last
  position it was sent. Nothing comes after `Lagged`; the subscriber resumes
  after the last position it got, or reads the state and subscribes from its
  position.
- **A catch-up ends as a subscription does.** An unsubscribe during a
  catch-up is answered after the last item handed out, and nothing comes
  after `Unsubscribed`. A subscriber that goes stops its catch-up at the
  follower's next round, and its subscription is let go. When the runtime
  shuts down, a catch-up ends with `Ended` like any subscription, and an
  item the follower was handing over at that moment is dropped rather than
  delivered after `Ended`.

## Idempotency

- **A command with an idempotency key is decided at most once while it is
  remembered.** Sending it again returns the first reply, marked as a
  repeat, also after a restart (D42).
- **A key is scoped to its routing key** (D43) **and, by default, to the
  caller's tenant and principal.** The same idempotency key under two routing
  keys means two commands, and a repeat of one never gets the other's reply,
  even if the two routing keys have the same hash: waiting entries with the
  same hash are kept in a collision chain and matched by their exact routing
  key and caller scope (superseding D154). When `EngineConfig::idem_scope` is
  `true` (the default), the gateway also scopes each key to the caller's
  length-prefixed `(tenant, principal)` established by the checks, so callers
  of another tenant or principal neither receive the stored reply nor collide
  on the same key.
- **The memory is bounded.** The table holds a limited number of entries
  and bytes, and forgets the oldest first (`idem_entries`, `idem_bytes`; the
  bytes count the replies, their routing keys, and the caller scope framing
  when `idem_scope` is enabled). A repeat that comes after its entry was
  forgotten is decided again.
- **A reply larger than `idem_bytes` is never remembered,** so a repeat of
  its command is always decided again. Nothing else is forgotten to make
  room for it (D147). A configuration that lowers `idem_bytes` from its
  256 MiB default should keep it at least the longest routing key plus the
  longest caller scope framing plus the longest reply the application gives.
- **Callers who share a scope need unguessable keys.** With
  `EngineConfig::idem_scope = true` (the default), callers of different
  tenants or principals are isolated; callers who share one `(tenant,
  principal)` scope (including unauthenticated callers, who share the empty
  principal within a tenant), deployments that set `idem_scope = false`, and
  unscoped legacy entries replayed from records written before scopes until
  they age out (`idem_legacy_max_records`, 65,536 records by default) can
  still see one another's replies if they guess an idempotency key. Use 128
  random bits, or authenticate callers so each gets its own principal.
- **A rejected command is not remembered** (D44). Sending it again decides
  it again, against the state as it is then.
- **A key derived from what a protocol carried is the deployment's own.**
  Where HTTP, MQTT, SMTP or JMAP carries no key of its own (an HTTP or
  MQTT value that is not exactly 32 hex digits, an SMTP message, a JMAP
  request's id and the place of a call), the gateway derives the key with
  the derivation key of the routing seed, which no protocol crate holds.
  Only the server's own code sees a derived key: the gateway's checks, as
  they see any key, and the engine; hooks, sinks and the application's
  contexts do not, and no reply in any protocol carries one. A derived key
  reaches no client, and travels only between the members of a group,
  which share the seed. So no client can send another's derived key as a
  key of its own, and one value sent over two protocols gives two keys.
  The seed does not keep apart two callers who send the same value over
  the same protocol: they get the same key, by design, and meet as any two
  callers with one key do, under one routing key, and where keys are
  remembered for the caller's scope (`idem_scope`, on by default) only
  within one tenant and principal.
- **A directory made before seeds derives keys as 0.2.0 did,** so that a
  command sent before an upgrade and again after it is still a repeat.
  Those keys are a hash that anyone can compute, the same for HTTP, MQTT
  and SMTP: there, a client that knows another's value can send the key it
  gives as 32 hex digits.

## The log on disk

- **A batch is in the log whole or not at all.** It is written with one write
  and checked with two CRC-32C checksums, one over its header and one over
  its body.
- **Damage is reported, never skipped.** Opening the log cuts off a torn
  last batch quietly: it was never acknowledged. Any other damage in the
  last segment, or in the header of any segment, makes the open fail with
  the position at which it was found. Damage to a batch of an older segment
  makes the read that reaches it fail the same way. The cases below cannot
  be told apart from a torn write. The fifth, with more than one write of
  the log in flight, reaches past the last batch, and the open reports what
  it cut.
- **Each segment starts where the one before it ends** (D481). Opening the
  log reports a segment before the last that runs past where the last starts
  or ends short of it, whatever their format, and a reader reports a segment
  that runs past where the next starts when it reads through into it, as it
  reports one that ends short.
- **No record takes the last position there is, 2^64 − 1** (D475, D478).
  A batch header that says otherwise is damage, an append that would need
  such a batch is refused, and a partition whose log has reached 2^64 − 2
  refuses every command with `Internal` and writes nothing.
- **No append writes into a unit that holds an acknowledged batch**
  (D501, D502). Every batch is padded with zeros to the write unit of the
  log's files, on every path: the largest span a write may rewrite on its
  way to the medium, which is the largest of 4 KiB, the page size (16 KiB
  on Apple Silicon), the device's physical block where Linux says it, and
  the alignment of direct writes. A drive without power-loss protection can
  leave the whole of a unit it was writing as noise; that costs at most the
  batch being written, never one acknowledged before it. Padding costs less
  than one unit a batch on disk. A segment that a build before this one, or
  0.2, wrote without padding takes no more batches: the next starts a new
  segment. A file system whose unit is more than 64 KiB, which a batch
  header cannot pad to, fails the open with an error that names the unit.
  The view store's journal (D503), the view store larger than memory (D505)
  and the JSON Lines sink (D504) keep the same rule.
- What a torn write looks like rests on what disks and file systems
  provide: after a crash, each 512-byte sector a write touched holds the new
  bytes or the old ones, never a mixture. Segments are filled with zeros
  before use, and at every open the rest of the last segment is written with
  zeros again and synced. If that sync fails, the open fails, and the next
  open writes the zeros again, whatever the cache shows (D133). What a torn
  batch left where its header goes is kept by that write and made zeros by
  two more, each synced, so that a write of the open that fails part way
  leaves a log the next open reads as it did (D509). A disk that writes
  in blocks can instead leave a block a write touched as noise from end to
  end. Since every batch is padded to a unit that covers the block, such
  noise lies only where the batch being written was going: noise where its
  header goes, or where the header of the segment it opened goes, and noise
  in its body, is cut off with it, as long as no batch after the noise
  shows that the log went on (D510). Noise or a bit that rotted in the
  padding of the last batch costs nothing: a batch whose header and body
  pass their checksums is whole and is kept, and the open writes its
  padding as zeros, after a close in order too (D512). The open's own write
  of the last batch again, the same bytes, can leave a block of it as noise
  the same way, in a batch that was acknowledged: before that write, the
  open keeps a copy of every acknowledged byte in the units it writes into,
  in a file of its own, synced with its directory, and an open that finds
  the copy puts it back before it reads the log (D511).
- **Each batch is the one that belongs in its place.** Each batch names the
  chain hash of the batch before it, a hash of that batch's own chain hash,
  view, position, number of records and body checksum, and the first batch
  of a segment names what the segment's header names, the chain hash of the
  last batch of the segment before (D291, D292). A batch whose checksums
  pass and that does not continue the chain is damage, and is reported like
  any other: a batch or a segment copied in from another log or from another
  history of this one, or a batch rewritten in another view or to follow
  another batch. Opening the log checks the chain through the last segment
  and its link to the segment before; a read checks each batch it reads and
  each boundary it crosses (D296).
- What the chain does not do: it does not protect the very last batch
  against a rewrite that keeps its checksums whole, since no batch after it
  names it and a log on its own keeps its chain hash nowhere else; it covers
  a batch's body only through the body's CRC-32C, so a change to the body
  that keeps the same CRC-32C is not seen; and its key is public, so it
  finds accidents and mixed-up data, not someone who sets out to forge a
  log.
- **Logs that zero-rs 0.2 wrote** open and are read as they are, by the
  rules they were written under, with no chain to check. The first append
  starts a segment of the new format, and from then on zero-rs 0.2 cannot
  open the log. Until then every segment stays in format 1 (D293, D294).

Five cases cannot be told apart from a torn write:

1. Damage confined to the body of the very last batch looks exactly like a
   torn write, so that batch is cut off. It was the last one written, but
   it may have been acknowledged.
2. Damage to the header of the last batch that zeroes one of the two sectors
   it straddles looks like a header torn at the sector boundary, so that
   batch is cut off too. The same damage to any other batch is reported,
   because the batches after it show that the log went on (D115).
3. Zeros over the header of the last batch, as a lost sector leaves them,
   look like the end of the log, so that batch is cut off as well. Zeros
   anywhere else, a segment's own header included, are reported where
   batches after them show that the log went on (D132). A last segment
   whose batches all start in its first sector, as one that holds a single
   batch does, and that loses that sector shows none: after a close in
   order the open reports it, because the close recorded how far the log
   reached; without one the segment is taken for one never written and
   removed with its batches, and if it is the log's first, the log starts
   again empty. Of the same class: on a write unit larger than 4 KiB,
   after a crash, a last batch whose header fails its checks, damaged
   anywhere in it, its magic included, and whose header ends in a zero
   byte, the top byte of the header's checksum, whether the damage zeroed
   it or it was zero already, as it is in about one header in 256, and
   whose body is zeros to the end of the 4 KiB block its header starts in,
   its first 4,048 bytes (3,984 in a segment's first batch; 4,064 and
   4,000 in a log zero-rs 0.2 wrote, whose batch headers are 32 bytes),
   looks like a header a write stopped inside of, as the open's own writes
   leave one (D509), so that batch is cut off too, whatever the rest of
   its unit holds, as long as zeros follow the unit to the end of the
   segment and no batch after it shows that the log went on. After a close
   in order no write was in flight, and this does not apply: such a batch
   is reported where it is, and so is such a header past where the close
   says the log ended, though no acknowledged record is missing then.
4. Damage to the header of the last batch that destroys its magic, beyond
   one that puts back to a header that passes its checksum, looks like the
   noise a disk that writes in blocks leaves, so that batch is cut off.
   The same damage to any other batch is reported, because the batches
   after it show that the log went on; after a close in order it is
   reported too (D510). Damage to the padding of any batch but the last is
   reported as well (D401, D512).
5. With more than one write of the log in flight
   (`RuntimeConfig::log_writes_in_flight` or `WalConfig::writes_in_flight`
   above 1, D519), a crash can tear a batch while batches begun after it,
   with it still in flight, reach the disk whole. None of them was
   acknowledged, since a batch is acknowledged only once every batch before
   it is durable, and the open cuts them all off. Damage at rest to one of
   the last batches, of any of the kinds above (its body, its header, zeros
   or noise over it), leaves the same bytes when each batch after it in the
   segment began while it was still in flight, the j-th after it with at
   least j batches in flight; then that batch and the batches after it had
   been acknowledged, and the open cuts them off too. Under a steady load
   with `K` writes in flight that is any of the last `K` batches in the last
   segment; under a light load, where each batch is durable before the next
   begins, only the last. The batch headers cannot narrow it: a batch begun
   while another was in flight cannot know that one's fate. Two mechanisms
   narrow that window without adding a sync to the append path while writes
   are in flight: when an overlapping append burst drains to zero writes in
   flight and the engine waits (`Log::note_idle`), `Wal` writes an
   asynchronous two-slot ping-pong high-water mark (`idle`, removed on a
   clean `close`), and callers that know a durable acknowledged floor
   (`Wal::open_at_least`, `Wal::open_deferring_at_least`, and
   `Storage::log_at_least`, which the strict single-node runtime populates
   from the latest intact snapshot or `DiskStore` checkpoint seal) pass that
   floor at open. Damage that would leave the log ending below either floor
   is refused with `LogError::Corrupt` before any tail byte is wiped, so
   only batches appended since the latest durable idle mark and above the
   caller's floor remain in the cut window (D662). What the open
   cuts off beyond the first batch inside that remaining window it says:
   `Log::cut_at_open` gives the
   position it cut from, the number of sealed batches after it and the
   positions they held, and the runtime lists it in `Health::log_cut` and
   `/healthz` in `log_cut` (D638). It cannot say whether they had been
   acknowledged; if clients were told of a commit at a position cut off,
   restore from a backup or an archive. With one write in flight, the
   default, nothing past the last batch is cut off: only the first four
   cases stand.

After a close in order, none of these cases is cut off. The close records
how far the log reached, and an open that finds the log ending short of
that fails and names both positions. That close record is emptied and
synced, then removed and the removal synced, before anything is next
written to the log (at the open when the open writes, and otherwise before
the first append), so after a crash, or any stop without a close, the cases
above stand.

A last segment whose file is lost, with no prepared segment above it, is
not seen either: without a close in order the log opens ending at the
segment before it (or starts again empty if it was the log's first segment)
and says nothing. When a prepared segment holding bytes remains above a
missing later segment (with an earlier written segment still present), when
any blank segment past segment 2 remains with no written segment below it,
or after a close in order, the open refuses and says so; a lost first
segment with only prepared segment 2 above it and no close in order also
starts empty. Segment preparation itself runs as multiple crashable steps
(create, chunked zero-fill, `set_len`, file sync, and directory sync),
exercised by `SimPrepare` and `Wal::open` torn-noise recovery (`D894`).

Snapshots and view stores carry checksums of their own. A view store's
journal starts each record on the write unit of its directory, so a commit
torn by a crash costs only its own batch (D503), and an open never writes
over its records: after a stop that was not clean, it writes a copy of the
last record after the journal's end, which stands for that record if the
device did not keep it (D514). The journal of a disk view is sealed under
a secret drawn at random when the view is made, unless
`DiskViewConfig::journal_secret` sets one, so that no value an application
writes can pass for a record of it (D603). A view made by 0.3.1 under
the default keeps the secret 0 until it is rebuilt. A view store of 0.2 is
moved to a new journal by its first commit in this version, and 0.2 cannot
open it after that. A JSON Lines sink ends every batch on the unit, with
spaces before the last line feed, so a crash in a batch leaves every
acknowledged line whole (D504). The log is kept from
the snapshot before the newest one, and never released past the slowest view
or sink unless a lag cap is configured (`RuntimeConfig::max_follower_lag_bytes` /
`default_sink_lag_bytes` cuts a lagging sink; `RuntimeConfig::max_view_lag_bytes` /
`default_view_lag_bytes` puts a lagging or failing view out of service so the log
can advance and the view can be rebuilt later). A damaged newest snapshot can
still be rebuilt from the one before
it (D48). In a replication group, a view or a sink that a snapshot from a
peer skipped past is the exception (a view can be rebuilt online from a peer
with `Runtime::rebuild_view` or `zr-ctl rebuild-view`, whereas a sink cannot):
see Replication.

## Storage I/O options

- **Direct writes (Linux, opt-in).** With `StdOptions::direct_io` and
  io_uring, a log on a file system that reports an alignment for direct
  writes (`STATX_DIOALIGN`) of at most its write unit writes each batch,
  padded to the unit as on every path, past the page cache as one write
  that is its own sync (`RWF_DSYNC`). Zeros still end the log. Where the
  file system reports no alignment, as tmpfs does, or a larger one than the
  unit, the log writes through the page cache, as without the option. A log that has padded opens
  only in this version or later (D401, D404). A direct write that fails,
  or comes back short, stops the partition and is never made again, as any
  failed write or sync does (D41).
- **Shared full flushes (macOS, opt-in).** With
  `StdOptions::shared_full_flush` and full syncs, the partitions of one
  device that write at the same time share full flushes (`F_FULLFSYNC`). The
  partition about to make a flush first waits, a quarter of a flush at most,
  for those still writing or syncing and for those the last flush served, so
  that one flush serves them all. A write is acknowledged only once a full
  flush that began after its own `fsync` has succeeded. If a shared flush
  fails, every partition that was waiting for it, or writing or syncing
  while it was made, stops, and nothing it was waiting for is acknowledged
  (D407, D413). Checked over 10,000 simulated seeds of four partitions
  with failed flushes and crashes: no acknowledged record lost, none
  acknowledged before it was durable (D408, D416). The shared-flush state
  machine (`crates/io/src/flush.rs` `mod model`) is also exhaustively
  model-checked under `loom` (`LOOM_MAX_PREEMPTIONS=3`) in the release gate
  (D896). A full flush that
  fails in another process is not seen, as without sharing.
- **Appends held back for more commands (macOS, with shared full flushes).**
  A partition whose log waits for full flushes that other partitions share
  holds its next append back, when none is on its way, until its batch holds
  as many commands as the last append carried or is full, or for a sixteenth
  of the time an append takes, smoothed, at most: about 290 µs on an M1, and
  62.5 ms at the very most. Nothing waits before the partition has timed an
  append, after its clock went back, or in a shutdown, which writes what was
  held back at once. Only the beginning of an append moves later: a command
  is still acknowledged only once it is durable (D38), a failed write or
  sync still stops the partition and is never made again (D41), and a
  partition still has one append on its way at most. Without shared full
  flushes, and on Linux, nothing waits (D419, D420).
- **Waking (Linux).** A partition asleep in its log while a write is on its
  way is woken by the first request that comes for it, through an eventfd
  its ring watches, not when its sleep runs out (D406).
  `RuntimeConfig::bell` turns this off.

## Replication

`zero-rs-cluster` keeps a partition's log on a group of `n` voting replicas
(`1..=MAX_REPLICAS`, typically `2f + 1` such as 3 or 5, including even sizes
such as 2 or 4 across online reconfigurations, with majority quorum
`n / 2 + 1` and fault tolerance `f = (n - 1) / 2`) plus catching-up learners,
by Viewstamped Replication with protocol-aware recovery and epoch-fenced
online membership changes. A runtime built with `Builder::group` or opened on
a formatted fleet directory (`Runtime::open_fleet` / `GroupConfig::node`)
hosts replicas for the partitions placed on that node and talks to peers over
the links it is given (D351, D540). A runtime built without group replication
runs one node, as before, and nothing in this section applies to it.

- **A batch is committed once f + 1 replicas hold it durably in one view.**
  Written, synced and intact; the primary's own copy counts only once
  synced. A committed batch is in the log of every later primary (D312,
  D314).
- **Under `Durability::Strict`, the default, a command is acknowledged only
  once the batch that holds it is committed.** Only a partition's primary
  decides commands. It builds its engine from a copy of the partition that
  has applied only what the group committed, so snapshots, views and sinks
  never see what was decided and not committed (D340, D353). Under
  `Durability::Relaxed` a caller can be told of a command that a change of
  primary then loses, as one node's crash can lose it.
- **An acknowledged command survives while at most f replicas are lost.**
  Any number of replicas may crash, restart, be cut off or stall at once:
  they lose only what was not synced, and nothing acknowledged depends on
  that (D321). This is for a `Durable` answer, and nothing acknowledged
  durably depends on what was not synced. A `Replicated` answer does depend
  on it, and survives as "Answers from replicated memory (opt-in)" states.
- **No replica votes twice in a view.** An anchored replica writes each view
  it takes part in to its superblock, and syncs it, before it says anything
  in that view (D309; an unanchored replica recovering from peers writes no
  view superblock and takes no part in elections until it has followed a
  primary's log, D311, D318). A view has at most one primary.
- **A replica that cannot trust its superblock takes no part until it has
  recovered.** It learns the group's view from f + 1 others, with a nonce,
  and takes no part in choosing a primary until its log has followed that
  view's primary (D310, D311).
- **By default, queries need no clock.** The primary answers a query only
  once its commit point covers everything its log held when the query
  arrived, and f backups have answered a heartbeat sent after it arrived
  (D318, D342). Commands and queries are linearizable however the clocks
  drift; clocks decide only how soon a lost primary is noticed. Each query
  costs a round trip to f backups (D384).
- **Under `QueryMode::Lease`, a primary answers queries from what it holds
  while f backups' leases last.** Each backup promises, in every answer to
  its primary, to take no part in a view change for `lease_duration` (100 ms
  by default); the primary counts on that until the time it sent what the
  backup answered, plus `lease_duration`, minus `max_clock_drift` (10 ms by
  default). Queries are linearizable while, over any `lease_duration` of one
  replica's clock, every other replica's clock runs at least `lease_duration
  - max_clock_drift` (about 5% fast or slow at the defaults), and while no
  process pauses longer than `max_clock_drift` between reading its clock and
  answering. A replica that starts takes no part in a view change for
  `lease_duration` (D381 to D383).
- **A group's replicas keep time by the runtime's clock:** the operating
  system's monotonic clock, unless `Builder::clock` replaces it. A clock
  given there must be monotonic, and under `QueryMode::Lease` it must keep
  within `max_clock_drift` as the operating system's must (D388).
- **A replica that is not the primary refuses with `NotLeader`** (code 13),
  naming the primary when it knows it (D302, D304). When a primary
  leaves its view, whatever it took and had not reported committed is
  refused `NotLeader`, naming the next primary when it is known, or
  `Stopped`: its outcome is unknown, and a command sent again with its
  idempotency key to the next primary is carried out at most once (D341,
  D42). Its subscriptions end with the same refusal, and nothing reaches a
  subscriber after it (D358).
- **A client from before this version is never sent code 13.** It is sent
  `Stopped` in its place, with the primary named in the detail (D360). A
  client of this version says on every connection that it reads code 13,
  with a ping that servers of 0.2 answer as any other (D391).
- **A replica whose application panics leaves its group.** It refuses every
  request `Stopped` until it is restarted, and the group goes on without it,
  as without any lost replica (D356).
- **`TcpLinks` are neither encrypted nor authenticated;** `zero-rs-server`'s
  `TlsLinks` are. `TcpLinks` are for a network the group trusts: whoever can
  reach a node's peer address can send it messages as a replica (D351).
  `TlsLinks` are for a network it does not trust: each connection is TLS 1.3
  on which both ends prove, with a certificate from the group's own
  authority, which replica they are, and each message must name as its
  sender the replica its connection proved (D392 to D394). When a peer
  certificate revocation list (CRL) is configured (`PeerTls::with_crls` /
  `--peer-tls-crl`), handshakes refuse revoked peer certificates (and stale
  CRLs unless explicitly allowed), and hot-reloading the CRL closes open links
  to newly revoked peers (`crates/server/tests/peer_revocation.rs`:
  `a_peer_whose_certificate_is_on_the_revocation_list_is_refused_both_ways`,
  `a_certificate_that_a_reload_puts_on_the_list_is_refused_at_the_next_handshake_and_its_links_closed`).
  Without a configured and current CRL, `TlsLinks` do not shut out a replica
  whose key is stolen before its certificate expires (D399), nor do they keep
  someone who can reach a node's peer address from tying up its connection
  slots for two seconds each (D397).

### Damage to a replica's disk

- **The superblock keeps the last generation written.** It is two copies
  written in turn, each in a unit of its own; an open never writes over a
  copy, and makes the file anew when a write, or a making, that did not
  end in a good sync left its mark. A crash, or a write or sync that
  fails, never loses the last generation whose write was synced, nor one
  an open gave out, even where the crash leaves a sector or a whole unit
  of a write as noise (D515, D516). An open that finds the mark and has no
  room to make the file anew is refused, with the error of a full disk
  that names the superblock, until there is room: it never gives out a
  copy the disk may not hold. A directory that refuses an empty file,
  which every write makes as its mark, refuses the start in the same way,
  naming the superblock, rather than stopping it at its first write. An
  open takes the newer whole copy. Damage to the newer copy gives the
  older one, which cannot be told from a write that never finished. Damage
  to both is reported, never guessed at (D300).
- **A damaged batch is faulty, never taken for absent** (D315). A replica
  finds damage when it starts and while it runs, by reading its log back
  (D319).
- **A faulty batch is repaired with a copy from a peer,** kept only if its
  chain hash matches the one known for it: from the batch after it, from the
  superblock's commit point, or from the primary's headers (D316).
- **A read I/O error on replica data is isolated as faulty or damaged, never
  fatal** (`#327`, D801). A read I/O error on a replica's batch file, segment
  unit, or parked copy (at start or while running) is reported as faulty or
  answered as damaged rather than stopping the store, so peer repair proceeds.
  A snapshot read I/O error does not stop the store or permanently clear its
  advertised snapshot, and the lagging peer rotates to other peers when a
  source replies `no_snapshot`. A partition whose store cannot be opened at
  startup (for example, an unreadable `doubt.mark`) is isolated to
  `Health::stopped` while healthy sibling partitions start and serve.
- **Nothing is truncated without proof that it was never committed.** A replica
  truncates its log only on four grounds, never at or below its commit point
  (or `commit_mem` in the same incarnation):
  - On catch-up or snapshot install, at a batch shown to differ from the
    followed primary's log (or lying past the primary's head when anchoring
    the view, or not chaining onto an installed snapshot's base, D316).
  - On adopting a higher epoch, above the committed membership entry `q`
    (past which the old epoch committed nothing) or above a cross-epoch
    snapshot's `base >= q` (refused if `commit > base`, with any newer-epoch
    batches above `base` fetched from peers after adoption) before writing
    the adopting superblock pair.
  - At start-up beside a trusted superblock, at a trailing incarnation entry
    (and any batches after it) in the superblock's active epoch (`> q`, with
    no marked epoch entry) above `commit_lsn` whose view exceeds the
    superblock's durable log view — batches from a view never made durable
    and therefore never acknowledged.
  - At start-up with no trusted superblock, after `0` when the log does not
    start at `1` or has a gap and its final unbroken run holds no readable
    header (D369), after which the replica recovers committed state from its
    peers before taking part (D310).

  A committed batch damaged on up to f replicas is repaired from the others,
  never truncated.
- **A primary holding a damaged batch that no peer has steps down**
  (D322). Such a batch was never committed, and the group goes on without
  it.
- **A write or a sync that fails is not tried again in place.** The replica
  stops, as a single node does (D41), and the group goes on without it (D350).
  The sole exception is a first failed directory sync on a single-batch write
  in `BatchStore` or a `SegmentStore` park: the store records `doubt.mark`,
  writes and syncs a fresh `.part` inode, renames it over the batch file, and
  syncs the directory once more (counted in `DiskStats::retried`,
  `Health::dir_sync_retries`, and `zr_partition_dir_sync_retries_total`; D835).
  Segment-unit writes, segment preparations, superblocks, bulk park syncs,
  cuts, removals, and releases never retry. When
  it starts again on the same machine, what that write left may be in the
  page cache and not on the disk, so every store settles in-doubt directory
  and tail mutations before reporting state or releasing anything behind
  it (D816). A batch store and a segment store's park record in-doubt
  renames in a two-copy `doubt.mark` (`park/doubt.mark` for the park,
  using a bulk sentinel for bulk staging or overflowed recovery) and
  re-copy marked entries—and the batch store's tail through a fresh
  `spare.part` inode, marking it if the start's own directory sync
  fails—before clearing the mark after a succeeding directory sync. The
  segment store recreates an empty `park/` directory before syncing `log/`
  so a doomed directory entry cannot vanish on a later crash, cleans up
  the target of a failed `begin_rename` (`.rpool` to `.rseg`) when its
  directory sync fails, and sweeps resurrected empty or all-zero `.rseg`
  files across sequence gaps while preserving a contiguous prepared spare.
  The superblock is written under `superblock.unsynced` (D516), always
  out-of-place via `superblock.new` + sync + rename + directory sync, and
  both `FileSnapshotStore::save` and replica snapshot installation
  (`SnapInstall`) bracket the rename with `snap-<lsn>.unsynced` (D521) so
  an in-doubt snapshot is rewritten under a fresh inode before it is held
  or released behind. In `SegmentStore`, `meta/tail.<lsn>` is pre-created
  at `0` on format, renamed in place when the covering mark is durable
  (keeping steady-state appends at zero directory syncs and zero listings),
  and durably lowered before cuts; segment scans refuse to let a
  1-unit misdirected multi-unit frame header swallow an adjacent `Mark`,
  and `class_log_with` downgrades position-independent frames contradicted
  by later position-bound marks, segment headers, or `HeaderCopy` owners
  (`D894`). Both `BatchStore` and `SegmentStore` pass 1,000-seed
  `every_fault` sweeps including lying-disk (`misdirected_write` /
  `corrupt_read`) and mid-prepare crash faults (`D894`). A replica's log in segments also writes the frames
  after its last mark again and syncs them before it reports any of them
  durable (D601), as the single-node log does for its last batch (D34).

### Releasing the log, and snapshots between replicas

- **A replica releases only committed batches, and only behind a durable
  snapshot of its standby.** It keeps its log from the snapshot before its
  newest, and its superblock names where its log starts, with the chain hash
  there, before any file of what it released is removed (D366).
- **A replica that lost its disk, or was away while its peers released what
  it lacks, comes back through a snapshot.** A peer sends its newest
  snapshot at or below its commit point in chunks, each checked by its
  CRC-32C as it comes; the whole file is checked before it is installed, and
  the replica's log then continues from the chain hash the snapshot names
  (D367, D368). Its standby starts again from it (D379).
- **A damaged batch that every peer released is replaced by a peer's
  snapshot,** not counted as lost (D370).
- **In a runtime, the standby's snapshots drive the release.** A standby
  takes one every `snapshot_every` records (100,000 by default), and its
  replica releases behind the one before its newest, or less while a view or
  a sink still needs more (D48); snapshots travel over the same links as the
  other messages, in chunks of `snapshot_chunk` bytes (1 MiB by default)
  (D379).
- **A log does not fill for want of a snapshot.** A standby saves a snapshot
  at every `snapshot_every` records it passes, however far behind the log it
  is (D486); a group refuses a `max_batches` below twice `snapshot_every`,
  so that at one record a batch a log has room for the records of the next
  snapshot (D487); and a replica started again may release its log up to the
  snapshot it kept before the one it starts from (D488). A view or a sink
  that is behind can still hold a log until it is full (D48).
- **A replica that cannot trust its superblock keeps every batch it
  acknowledged after where its log starts,** including a first batch that
  lost its header (D369).

### Online membership changes

A running group's voting membership and peer addresses can be changed online
(`Replica::submit_change`, `Runtime::{join, change_members}`, and `zr-ctl`
`add`, `remove`, `replace`, `address`, `drop-change`, `forget`, and `move`;
D540, D563, [PLACEMENT.md](PLACEMENT.md)). Each partition tracks its active
membership in an epoch-numbered `GroupRecord` stored in the replicated log and
in the Format 4 superblock's durable `GroupArea`. Every replica instance in a
partition is identified by `(node, stint)`, where `stint` is `0` at formation
and a fresh non-zero `u64` on each later learner join. While a membership
change is in flight—including across view changes, crash recoveries, and
cross-epoch snapshot installs—the following numbered protocol rules hold:

- **R1 (single-step membership changes).** Each membership entry (`GroupRecord`
  for `epoch + 1` appended as a marked batch at log position `q`) changes the
  voting list by at most one member—adding one caught-up learner, removing one
  voting member, replacing one voting member with one caught-up learner, or
  updating one member's typed addresses while keeping its `stint`—and refuses
  changes that cannot reach joint quorum with currently active peers
  (`crates/cluster/tests/entry_change.rs`:
  `test4_all_single_step_refusals_and_idempotency`,
  `test18_replace_with_dead_member_in_one_entry`,
  `test19_new_address_updates_record_and_keeps_stint`,
  `test31_clause2_blocks_three_to_four_with_one_down_and_allows_four_to_five`).
- **R2 (no batch after an open membership entry).** While a marked membership
  entry sits open at `q > max(commit, record.q)`, the primary appends no
  ordinary or further membership batch after `q` in the current epoch, and
  peers reject any verified header chain that places a batch after an
  unadopted membership entry (`crates/cluster/tests/entry_change.rs`:
  `test3_hand_out_window_and_open_entry_blocks_writes_and_reads`;
  `crates/cluster/tests/recovery_membership.rs`:
  `s8_b18_r2_historical_mark_stale_minority_headers_and_early`).
- **R3 (joint-quorum adoption and view-change inheritance).** An open marked
  entry at `q` is adopted into `epoch + 1` only once `q` is durably stored on
  a strict majority of **both** the current epoch's voting list and the
  proposed `next` voting list (and, when blob replication is enabled, once
  blob wholeness is confirmed across the new voting list). If a view change
  intervenes in the old epoch before adoption, any entry held by a majority of
  the old voting list is inherited intact at `q`, whereas an entry held only
  by a minority may be replaced unless dropped (`crates/cluster/tests/entry_change.rs`:
  `test2_remove_three_to_two_waits_for_staying_backup`,
  `test5_view_change_inherits_majority_entry_and_replaces_minority_entry`;
  `crates/cluster/tests/membership.rs`:
  `view_change_inherits_majority_marked_entry_and_replaces_minority_and_learner`).
- **R4 (strict two-phase durable adoption).** An anchored replica with an
  intact local chain up to `(q, hash)` and no unverified recovery mark above
  `q` crosses into the new epoch in two strictly ordered durable steps: it
  first truncates every log entry above `q` (`DiskOp::Truncate`) and waits for
  completion, and only then writes the adopting superblock pair
  (`DiskOp::SuperblockWithArea`) advancing `epoch`, `commit = q`, and
  `view = first_view` (`crates/cluster/tests/membership.rs`:
  `r4_adoption_cuts_above_q_before_superblock_pair_and_survives_crash_points`;
  `crates/cluster/tests/entry_change.rs`:
  `test6_primary_crashes_at_protocol_steps_and_adopting_write_gate`).
- **R5 (epoch fencing and epoch notices).** Every consensus message carries
  the sender's `epoch`. Frames from a lower epoch are never applied to the
  current view; an active replica drops them and answers with a rate-limited
  `Body::Epoch` notice carrying its `GroupRecord` (and a retired slot replies
  statelessly from its retirement record), while higher-epoch frames trigger
  verified crossing (`R4`) or unanchored entry (`R10`)
  (`crates/cluster/tests/membership.rs`:
  `epoch_fence_handles_every_lower_and_higher_epoch_frame_and_non_member_snap`;
  `crates/cluster/tests/recovery_membership.rs`:
  `s1_empty_headers_and_lower_q_fake_notices_are_refused`,
  `s3_s4_higher_epoch_notice_mid_adoption_and_superseded_superblock_with_area`).
- **R6 (stint fencing and learner restrictions).** Every peer slot is keyed by
  `(node, stint)`: frames whose `stint` does not match the active or proposed
  entry for `node` are dropped, isolating a returning old disk or a fresh
  learner reusing `node`. Learners catch up from snapshots and log batches,
  acknowledge only durable disk writes (`PrepareOk`), and never pre-vote, vote,
  grant or hold read leases, or become primary (`crates/cluster/tests/membership.rs`:
  `stale_pre_vote_receives_notice_learner_never_pre_votes_and_wrong_stint_votes_are_dropped`;
  `crates/cluster/tests/entry_change.rs`:
  `test1_add_learner_snapshot_and_repair_with_negative_quorums`,
  `s3_learner_recovery_during_load_open_entry_blocks_stale_prepare_ok`).
- **R7 (no client reads while a membership entry is open).** While an
  unadopted marked membership entry is present above `commit` on the primary,
  the primary answers neither `QueryMode::Quorum` nor `QueryMode::Lease`
  reads until adoption finishes, ensuring an isolated old-epoch majority cannot
  serve stale reads after the group has moved to `epoch + 1`
  (`crates/cluster/tests/entry_change.rs`:
  `test3_hand_out_window_and_open_entry_blocks_writes_and_reads`,
  `test7_and_8_old_majority_elects_after_replace_blocks_writes_and_stale_reads`).
- **R8 (epoch-scoped view numbering).** Views belong to their epoch and start
  at `record.first_view` (chosen so leadership stays on the current primary
  when it remains a voting member), even when `first_view` is numerically
  lower than the old epoch's view; startup refuses any superblock with
  `view < first_view` or `voted_view < first_view`, and same-epoch consensus
  messages below `first_view` are rejected (`crates/cluster/tests/membership.rs`:
  `r8_epoch_crossing_allows_view_decrease_and_boot_checks_r8_and_r9`;
  `crates/cluster/tests/entry_change.rs`:
  `test11_first_view_selection_restart_and_bad_first_view`;
  `crates/cluster/tests/recovery_membership.rs`:
  `s7_same_epoch_messages_below_first_view_rejected_while_recovery_and_ro_allowed`).
- **R9 (commit and log release stop below an unadopted membership entry).**
  Neither `commit` nor log release advances to or past an unadopted marked
  membership entry at `q` in the pre-adoption epoch (`commit < q`), even while
  the adopting superblock write is in flight, and startup refuses a superblock
  whose `commit >= q` in the old epoch (`crates/cluster/tests/membership.rs`:
  `r8_epoch_crossing_allows_view_decrease_and_boot_checks_r8_and_r9`,
  `release_stops_below_unadopted_marked_entry_including_in_flight_adoption`).
- **R10 (unanchored or recovering cross-epoch entry).** A replica that cannot
  prove `(q, hash)` from an anchored local chain—a joining learner, a
  recovering replica, a replica holding an uncleared recovery mark above `q`,
  or one installing a cross-epoch snapshot past `base`—enters the higher epoch
  unanchored (`recovering = true` with an epoch recovery mark, preserving any
  verified committed prefix) and completes a protocol-aware recovery round in
  the new epoch before voting or giving memory acknowledgements
  (`crates/cluster/tests/recovery_membership.rs`:
  `test14_cross_epoch_snapshot_b1_schedule_and_r4_branch`,
  `test25_healed_members_adopt_past_h_and_safety2_l1_l2_with_contrasts`,
  `test26_mark_boundary_edges_limit_case_and_persistence_points`,
  `s5_install_cross_epoch_preserves_committed_tail_and_ignores_retired_snap`).

### Replicated blob stores

When a replication group is configured with a local blob store
(`Builder::blobs`, unless `GroupConfig::shared_blobs` marks an external shared
store), `BlobCopier` replicates blob bodies over the authenticated peer links
using `BlobMessage` frames (tags `64..=70`; D534, D605, D654, D668):

- **R1 (upload quorum durability across active, proposed, and dropped sets).**
  Any replica accepts a client upload, writes the blob locally, and forwards
  or offers it to the primary. An upload is answered `Ok` only by the primary,
  and only once the body is durably stored on a strict majority
  (`quorum_of(n) = n / 2 + 1`) of `current`, of any active proposed `next`
  set, and of any `dropped_next` set that was open while the offer was in
  flight; stepping down immediately cancels open offers
  (`crates/cluster/tests/blob_copier.rs`;
  `crates/cluster/tests/blob_membership.rs`:
  `non_primary_and_open_entry_loading_refuse_blob_uploads`,
  `step_down_cancels_open_offers_and_never_completes_on_old_list_alone`,
  `dropped_proposed_set_is_still_needed_before_the_role_change_arrives`,
  `offer_completes_after_a_dropped_change_once_both_sets_have_a_quorum`).
- **R2 (absence voting in `current` only).** A missing blob load returns
  definitive `NotFound` (rather than `Unavailable` while peers are unreachable
  or repairing damage) only when `whole_quorum_of(n) = (n - 1) / 2 + 1` whole,
  undamaged members of `current`—never counting `next` or learners—confirm
  absence, guaranteeing overlap with every `R1` upload quorum of `current`
  (`crates/cluster/tests/blob_membership.rs`:
  `small_and_even_groups_r1_r2_r3_thresholds`;
  `crates/cluster/tests/blob_copier.rs`).
- **R3 (wholeness name-list sync and reconfiguration gate).** A joining or
  healing replica marks its blob store `whole` (`joined.mark`) only after
  syncing name lists from `whole_quorum_of(n)` whole members of `current`,
  fetching every missing body, and advancing blob pins through its join point.
  Before adopting a membership change that adds or replaces a voting member,
  the primary requires `WholeStatement` confirmation across the new voting set
  so every `R1` quorum of the new epoch preserves all committed blobs
  (`crates/cluster/tests/blob_membership.rs`:
  `clause_3_wholeness_check_deadlock_free_and_fenced_by_nonce_and_recovery`,
  `small_and_even_groups_r1_r2_r3_thresholds`).
- **R5 and R6 (blob epoch, stint, and learner fencing).** Every `BlobMessage`
  checks `epoch` before any role, stint, or body handling (`R5`, emitting a
  rate-limited `EpochNotice` to lower-epoch senders) and rejects senders whose
  `(node, stint)` mismatches the active or proposed membership lists (`R6`),
  while serving read-only `Want` and `List` requests to same-epoch catching-up
  learners without counting learners toward `current` `R1` or `R2` quorums
  (`crates/cluster/tests/blob_membership.rs`:
  `epoch_stint_learner_fencing_and_stateless_retired_blob_notice`).

## Answers from replicated memory (opt-in)

By default an answer means the command's batch is on the disks of a majority
of the replicas. A partition may allow a weaker promise, which a command
asks for. Its answer then comes once the batch is in the memory of the
replicas: every replica (`All`, the default) or a majority (`Majority`). The
disk writes are queued at that moment and follow in the background. Every
answer says which promise it got: `Replicated` or `Durable`. A command that
asked for `Replicated` may get `Durable` when that came first. A command
never gets less than it asked.

A request that cannot read which promise it got is answered `Durable`,
whatever the partition's default: a native client that did not name the
promise capability, an HTTP request without the `zr-promise` header, and
every protocol whose requests have no promise field. While any replica of
the group speaks only the older peer protocol, every answer is `Durable` and
says so.

- **What a `Replicated` answer survives, with `All`.** The stop of any
  replicas, a power cut included, as long as one replica that acknowledged
  the batch did not stop before its own disk held it. Any network partition.
  A crash of a majority that leaves one replica running.
- **When it is lost, with `All`.** Only if every replica stops uncleanly
  before its own disk holds the batch: a power cut of the whole group, a bug
  that stops them all, or stops one after another with none written in
  between.
- **With `Majority`.** It is lost if every replica that acknowledged it
  stops before its disk holds it. A crash of a majority at one moment can do
  that: a shared power supply, a rack, one bug.
- **What is not narrowed.** A `Durable` answer, a default read, an
  `after_commit` hook, a rejection, and what the standby, snapshots,
  checkpoints, views, sinks, default subscribers, backups and blob release
  see are exactly as without this mode. They follow the point where a
  majority holds the batch on disk. A change of primary, a halt or a
  shutdown never releases a `Durable` answer that only memory holds: it
  refuses it. Within one incarnation, a `Durable` answer at position `p`
  also means every command before `p` is durable, including `Replicated`
  ones.

### The narrowings, named

1. **What may be lost.** A `Replicated` answer, a delivery to a subscriber
   or a query that asked for the memory point, and a reference to a blob in
   such a command may be of a write that is then lost: with `All` only if
   every replica stops before its own disk holds it, with `Majority` if
   every replica that acknowledged it does, and with either if the operator
   restarts the partition while a replica that holds it is away.
2. **A lost command is not applied.** A retry of it runs again, as a new
   command. A timer set in a lost record fires again. No `after_commit` hook
   ran for it.
3. **A loss is never silent to a client that looks.** The group starts a new
   incarnation, whose log ends at a boundary at or above every point a
   majority held on disk. The client library reports each `Replicated`
   answer above the boundary as lost. At most `max_unsynced_bytes` of
   commands, acknowledged within `max_unsynced_age`, can be lost this way. A
   client of the HTTP gateway, and a client that restarts and so forgets its
   answers, learn of a loss only by asking (`wait_durable` or `boundaries`).
4. **Availability after a stop of every replica.** While a partition has
   given a memory acknowledgement in the last `clean_after`, a stop of every
   replica needs every replica back, each allowing it, before the partition
   serves again by itself, and it does so at most once in `auto_window` (an
   hour by default); otherwise the operator's command with `restart_quorum`
   replicas (a majority by default). Without the mode a majority would do. A
   replica whose superblock is damaged, or whose damaged log leads the whole
   logs, leaves only the operator's command.
   This holds for every client of the partition. A partition where no
   command asks for `Replicated` is never in this state.
5. **With `Majority`**, a change of primary needs a majority of replicas
   that kept their memory. One restarted replica plus one unreachable
   replica stops the partition for every client until one of them returns.
6. **With `All`**, a `Replicated` answer waits for the slowest replica.
   While a replica is down, behind or slow, answers fall back to `Durable`
   and say so.
7. **Positions carry the incarnation, for a client that asked.** A client
   that asked for the promise is given each position with its incarnation. A
   position of an earlier incarnation above its boundary is refused, naming
   that incarnation and its boundary, wherever it is sent: a query's start,
   a subscription's resume, an event id, `wait_durable`. A position of an
   incarnation the server has not yet reached is refused as not caught up,
   to be retried. A client that did not ask is given only durable positions,
   which name the same record in every incarnation. A `Durable` answer is a
   barrier only within its incarnation.
8. **The first memory acknowledgement after a quiet spell** costs one more
   durable superblock write on each replica.
9. **A group of one replica, and relaxed durability,** refuse the mode.
10. **A command queued behind the superblock write** that starts or ends a
    spell of memory acknowledgements waits one disk sync more.
11. **On a partition where some commands ask for `Replicated`**, a `Durable`
    answer, a default query and a push to a default subscriber may wait
    behind the disk writes of earlier commands that were answered from
    memory. That is at most `max_unsynced_bytes`.
12. **A change of primary** waits for each replica's backlog of such writes
    to reach its disk, since a replica offers its log only when no write is
    in flight.

## The gateway

- **Only a check can say who sent a message.** Principal and tenant are
  cleared before the checks run (D95). Whatever a client writes there is
  ignored.
- **Blob requests pass the checks too** (D151). A store is checked as a
  command named `zr.blob.store`, a load as a query named `zr.blob.load`,
  each with the credential it came with.
- **A blob's name works as a capability, unless blobs are kept apart by
  tenant.** In the shared space, the default, whoever knows a blob's name
  and passes the checks for `zr.blob.load` can read it (D153). A store
  opened with `BlobScope::TenantKeyed` keeps each tenant's blobs apart: see
  Blobs.
- **A subscription keeps the key the client sent.** A check may change the
  key a subscription is routed by, as the tenant check does. The client
  still ends it with the key it sent, and its pushes name that key (D149).
- **Early data (0-RTT) is taken only for what is safe to repeat:** queries,
  subscriptions, unsubscriptions, commands with an idempotency key, and
  blob loads. Anything else is answered `TooEarly`, which is HTTP 425
  (gateway fixed rule 4), blob stores among them: storing the same bytes
  again holds them once, but each replay would write and read them again
  (D241). Over TLS on TCP, early data is off altogether (D103).
- **A batch is answered message by message.** The messages of a
  `MESSAGE_BATCH` are taken in order, each as if it had come in a frame of
  its own: every limit and check applies to each one, early data among them,
  so a command that is not safe to repeat is refused `TooEarly` on its own.
  A message that is refused gets its own `Refused`, and the rest of the
  batch goes on (D263). Only the checks that decide from nothing but the
  credential and the time, such as token verification, may run once for the
  messages that share the batch's credential, and each of them gets what
  those checks decided (D262).
- **A batch that breaks the protocol is not taken in part.** It ends the
  connection with a `GOAWAY`, and none of its messages is taken (D257).
- **Every parser is bounded,** in size, depth and time (gateway fixed rule
  5). Each message is limited too (D96), and so is each connection (D97).
  The fuzz targets in `fuzz/`, run with `scripts/fuzz.sh`, hold each codec
  and carrier to bounds on its allocations, on how often it is driven beyond
  once for each byte it moves, and on the bytes it sends, all growing with
  its input, and check that a closed connection holds none of the server's
  memory budget (D459, D462, D463).
- **A client that stops reading is closed, not buffered for** (gateway fixed
  rule 6). Each protocol bounds the output it holds for one connection.
- **The counters are served only where the operator says.** `GET /metrics`
  answers only on the HTTP, HTTPS or HTTP/3 listeners named in
  `ServerConfig::metrics_listeners`, and there are none by default (D454).

## The native protocol

- **Version negotiation and batching.** A client that sends no hello speaks
  version 1; if it never sends a `MESSAGE_BATCH`, it sees the protocol of
  zero-rs 0.2 byte for byte and is never sent an `OUTBOUND_BATCH`, and once
  it has sent a `MESSAGE_BATCH` its replies and pushes may come gathered in
  `OUTBOUND_BATCH` frames in order (D256). A client that sends a hello
  negotiates up to version 2 and may receive `OUTBOUND_BATCH` frames whenever
  both hellos name `CAP_BATCHES` — which the shipped 0.3+ client does by
  default whenever its limits allow — even if it never sends a
  `MESSAGE_BATCH`; if its hello omits `CAP_BATCHES`, it is never sent an
  `OUTBOUND_BATCH` even if it sends a `MESSAGE_BATCH`. A 0.2 server answers
  a `MESSAGE_BATCH` with a `GOAWAY` (D256).
- **A goodbye with a code the client does not know is taken as one,**
  `Unknown` with its code, not as a broken protocol; a goodbye with code 0
  is a broken protocol (D302).

## Blobs

### What a blob read checks

- **A blob is named by the SHA-256 of the bytes the store was given.** Before
  the name is given, the bytes written are read back and compared with them
  by a CRC-32C, unless `BlobConfig::read_back` (default `true`) is turned
  off; bytes that reached the file changed are then found by the chunk
  checksum when read.
- **Every read checks the file's length and header against the name asked
  for, and the CRC-32C of each chunk it returns bytes from.** A damaged or
  cut-off file produces an error, never wrong bytes and never a panic.
- **The SHA-256 is not worked out again when a blob is read, unless the
  store is opened with `BlobConfig::verify_on_read`,** which defaults to
  `false`. Without it, someone who can write files in the store's directory
  can replace a chunk with other content and a recomputed CRC-32C, and a
  read returns those bytes. With it, the first read through each file a
  handle opens hashes the whole content before returning any byte, such a
  file fails with `Corrupt`, and storing the content again replaces it. The
  check covers the file as opened; changes made while the handle keeps the
  file open are checked by CRC-32C alone.
- **The background scrub and `verify_blobs` always check SHA-256 against
  each blob's header hash,** whether `BlobConfig::verify_on_read` is on or
  off. A committed blob whose chunk was altered with its CRC-32C recomputed
  is reported as damage by the scrub (and by `verify_blobs`) even under the
  default read setting. Under `BlobScope::Shared` the header hash is also
  checked against the file name; under `BlobScope::TenantKeyed`, tenant-name
  binding is checked on read when the tenant name is supplied.
- **In a replication group, a corrupt local blob is quarantined and repaired
  from peers without stopping the node's blob service.** When a peer read,
  copier stat, or client load encounters `StoreError::Corrupt`, the store
  renames the damaged file aside (`.corrupt` / `corrupt-staged-*.corrupt`),
  clears `joined.mark` until active partition copiers finish repairing, and
  counts the damage in `Health::blob_damage` (`BlobCounters::damaged_local`).
  The node continues serving healthy blobs, withholds absence votes and
  wholeness coverage while a repair is open, answers client loads via peer
  fetch, and removes the quarantined file once a verified replacement is
  synced (D654). Directory rename or sync I/O errors remain fail-stop.

### Blobs kept apart by tenant

A blob store opened with `BlobScope::TenantKeyed` names each tenant's blobs
in a space of its own. The tenant is the one the gateway's checks give a
request; whatever tenant a client writes is cleared before the checks run,
and a request no check gives a tenant to is the empty tenant's. Keying keeps
apart only the tenants the checks tell apart.

- **A tenant cannot read another tenant's blob, nor learn whether another
  tenant holds some content, by asking for it.** A load of another tenant's
  name, of a name made up, or of the SHA-256 of some content is answered
  `NotFound`, exactly as for a blob that does not exist: the same status,
  header fields and body over HTTP, the same refusal over the native
  protocol. The answer is decided from the name alone, by a keyed tag
  compared in constant time, before the store looks at the disk, so it takes
  the same path whether or not anyone holds the blob. A name cannot be
  forged without the secret, so every load that reaches the disk is of a
  name the tenant got by storing the content, or was given. The same content
  stored by two tenants is stored twice; storing it says nothing about the
  other tenant's copy.
- What keying does not hide:
  - Within one tenant's space, as D153 says for the shared space, a member
    of the tenant can learn whether some content is held already, by how
    long a store of it takes, or because at the bound on staged uploads a
    store of content held already is not refused.
  - A name carries the content's length.
  - The blob workers' queue, the disk and its cache are shared, so a tenant
    can see how busy they are, though not what with.
  - The bound on staged uploads is shared by all tenants: one tenant's
    uploads can fill it, and then every tenant's new uploads are refused
    with `Overloaded` until facts name them or they are swept. The refusal
    does not say how many uploads are staged.
  - Keying is about names, not encryption. Content is stored in plain form,
    and each file's header holds the content's SHA-256, so whoever can read
    the store's directory can read every blob and confirm a guess.
  - Whoever holds the secret can compute every tenant's names.
  - A tenant that is given another tenant's name can name it in a fact and
    so keep it from being swept, though not read it.
- **The secret is at least 16 bytes** (32 random bytes are advised) and is
  never shown by `Debug`. Changing it changes every name: the blobs stored
  under the old one stay on the disk but no name reaches them, and loads of
  old names are `NotFound`. There is no rotation.

### Uploads kept only once a committed fact names them

Staging applies only when the application reports the blobs its facts name
(`App::TRACKS_BLOBS`, with `App::blob_refs`) and the blob store stages (both
`FileBlobStore` and `MemBlobStore` do). Otherwise every upload is kept for
good, as before, and nothing is ever swept: an application that does not
report its blobs never loses one. When uploads are staged:

- **An upload is answered only once it is durable,** staged until an expiry:
  `blob_ttl` (default 300 s) after the later of the clock's time and the
  latest time any partition has stamped records with. Until it is swept it
  reads like any other blob.
- **The contract.** A committed fact that names a staged blob keeps it for
  good if the fact's record is stamped at or before the blob's expiry and
  the command was decided after the upload was answered. In practice: decide
  the command within `blob_ttl` of the upload's answer. A clock that jumps
  forward shortens that. `blob_refs` must name every blob a fact names, the
  same way every time it is asked.
- **A follower thread pins the blobs each committed fact names,** never the
  partition. Pins are durable and idempotent, and the follower keeps a
  durable checkpoint, so the log is never released past a fact whose blobs
  are not pinned, and a restart pins again from the checkpoint.
- **Every `sweep_every` (default 60 s) a blob worker removes,** a bounded
  number at a time, the staged blobs whose expiry is before the horizon: a
  time before which every record of every partition has had its blobs
  pinned. A staged blob no fact names is therefore removed once its expiry
  has passed and the pin followers have caught up past it: typically within
  `sweep_every` of its expiry.
- **A partition that has stopped holds every sweep back** until the runtime
  is started again; staged uploads then accumulate.
- **Staging is bounded** (by default 65,536 blobs and 16 GiB). An upload
  that would pass the bound is refused without waiting, with `Overloaded`
  and a hint of when to retry: 503 over HTTP, a 452 reply over SMTP. An
  upload of content held already takes no room.
- **Sweeps record durably how far they have removed blobs.** After a restart
  no record is stamped earlier than that, whatever the clock says.
- **If records were released from the log while nothing pinned them** (the
  application did not report its blobs for a while, the runtime ran without
  a blob store, or 0.2 ran on the same data), the next start that stages
  keeps every staged blob for good, since any of them may be named by one of
  those records.
- **A fact that breaks the contract may find its blob gone.** The fact
  stands; the follower counts it in `Health::missing_blobs` (the count is in
  `/healthz`) and keeps the latest 16 in `Health::last_missing`. A fact that
  names a blob never stored is counted the same way. A load of a swept blob
  is `NotFound`.
- **Blobs kept for good stay for ever,** unless an erasure releases the
  last recorded pin of one: see Cryptographic erasure.

### Stores written by zero-rs 0.2

A store written by 0.2 and opened with the default configuration (shared
naming) reads every blob it held, under the same names, and keeps them for
good; uploads made after the application starts to report its blobs are
staged, and a fact naming an old blob leaves it as it is. A store opened
with tenant keying no longer reaches the blobs it held under shared names;
there is no migration.

This version adds files to the store's directory only when staging, blob
replication, or placement-keyed erasure pins are used: `staged-*.blob`,
`pinned-*.lsn`, `swept.time`, `joined.mark`, `sync-*.lsn`, `pins-*.bin`, and
`released-*.mark`. Opened by 0.2
again, such a store reads every blob kept for good under a shared name as
before; 0.2 does not see the staged blobs and leaves their files alone; and
it reads blobs kept under tenant-keyed names as damaged, since their headers
hold the content's SHA-256 and not the name. 0.2 neither pins nor sweeps,
and may release the log past facts whose staged blobs this version had not
pinned yet; when this version runs on the data again, it keeps every staged
blob for good, so none of those is lost.

## Upgrades and version compatibility

### Data directories of zero-rs 0.2

A data directory that zero-rs 0.2.0 wrote, with any of the stores it writes
(the log, snapshots, map views, blobs and a JSON Lines export), opens with
this version and answers what 0.2.0 answered: each balance at its position,
each view entry and checkpoint, each blob's bytes, the export's positions,
and each command remembered by its idempotency key as a duplicate, with its
first reply and position, with every key in the partition 0.2.0 put it in.
This version then writes to it, and opens it again, and leaves its
`partitions` file as 0.2.0 wrote it. `crates/zero-rs/tests/upgrade_0_2.rs` checks this on every commit
against a directory 0.2.0 itself wrote.

A view journal, a view base, a snapshot file, a partition's snapshot or a
blob file of a later version is refused with the version it has. When the
logs were closed in order with their next segment prepared, and no
temporary file of a write cut short is left, the refusal changes nothing in
the directory but the runtime's lock file, `lock`, empty, which the runtime
takes before it reads anything and which 0.2.0 never reads, and what a JSON
Lines export adds when it opens: its lock file, and, when its newest file
has no checksums, a new file begun with its header. `crates/zero-rs/tests/upgrade_0_2.rs` compares the directory 0.2.0
left byte for byte before and after each of these refusals. An open with
recovery or preparation to do, after a crash or with no segment prepared,
writes before the later stores are checked.

### On-disk formats and reading with the release before

Every versioned binary on-disk format carries a version in its header and
refuses any later version it does not know, naming the version it saw
(`crates/wal/tests/unknown_format.rs`, `crates/core/tests/record_scope.rs`,
`crates/zero-rs/tests/upgrade_0_2.rs`, and `crates/wal/src/superblock.rs`).
Whether zero-rs 0.2.0 can open what 0.3.0 wrote depends on the format:

| Format | What 0.3.0 reads and writes | Can 0.2.0 open what 0.3.0 wrote? |
|---|---|---|
| Write-ahead log (`ZRWAL`) | Reads v1, v2, v3, v5 (single-node) and v4 (replica). Leaves a 0.2.0 v1 segment as it is until the first append, which closes it and opens a padded v5 segment (D402, D501). | **No, from the first append on (D294).** Before any append, 0.2.0 opens the untouched v1 segments. After the first append (or in any new 0.3.0 log or replica log), 0.2.0 refuses the segment, naming its format version. |
| Partition snapshots (`ZRSS` file, `ZRSNAP` payload) | Reads file v1 and payload v2 through v5; writes file v1 and payload v2 when only 0.2-compatible fields are present, or v3 through v5 for newer fields (scoped idempotency keys, system entries, incarnation boundaries). Kernel tables append a trailing section even on v2. | **Only payload v2 without kernel tables.** 0.2.0 reads file v1 carrying payload v2 (with no tables section); it refuses payload v3 and above, naming the version, and refuses a trailing tables section. |
| Map views (`FileViewStore`: `ZRVB` base, `ZRVJ` journal) | Reads base v1–v2 and journal v1–v2; writes padded journal v2 (D503), base v1 for small one-step compactions, and base v2 for stepped or submitted compactions. | **No, after the first commit in 0.3.0.** Before any commit, a 0.2.0 view stays on v1. Once 0.3.0 commits (moving the view to journal v2) or writes a v2 base, 0.2.0 refuses it, naming version 2. |
| Disk-backed views (`DiskViewStore`) | New in 0.3.0 (`ZRVD`, `ZRVM`, `ZRVN`, `ZRVK`, `ZRVC`, `ZRVB`, `ZRVI`). | **No:** 0.2.0 has no `DiskViewStore`. |
| Blob store (`FileBlobStore`: `ZRBL`) | Reads and writes file v1; adds auxiliary files (`staged-*.blob`, `pinned-*.lsn`, `swept.time`, `joined.mark`, `sync-*.lsn`, `pins-*.bin`, `released-*.mark`) when staging, blob replication, or erasure pins are used. | **Yes for committed shared-scope blobs.** 0.2.0 ignores staging and mark/pin files and refuses tenant-keyed blobs as damaged (hash mismatch against filename). |
| Partitions file (`partitions`) | Preserves an unseeded 0.2.0 `WholeKey` file byte for byte; writes seeded or `Prefix`-rule files when configured. | **Only unseeded `WholeKey` files.** 0.2.0 refuses seeded or `Prefix`-rule files as damage. |
| JSON Lines export (`JsonlSink`) | Opens 0.2.0 exports and begins a new checksummed, unit-padded file on open (D504). | **No, once 0.3.0 has opened the export,** even with nothing appended. |
| Replica superblock (`ZRSUP`) | Reads and writes version 4; refuses any later version naming the version. | **No:** 0.2.0 has no replication groups or superblock reader. |

### Native clients across 0.2.0 and 0.3.0

Both cross-version native client/server directions are supported for every
call zero-rs 0.2.0 has (handshake, `ping`, `command`, `command_idem`,
`query`, `signal`, `subscribe`, pushes, `unsubscribe`, pipelined `send` /
`flush` / `recv`, `store_blob` / `load_blob`, refusals, and `finish`):

- **A 0.2.0 client against a 0.3.0 server** sends no hello and no
  `MESSAGE_BATCH`; the 0.3.0 server speaks protocol version 1 unchanged,
  sends no `OUTBOUND_BATCH`, maps `NotLeader` to `Stopped` (D256, D360),
  and maps `Damaged` (16) to `Internal` (12).
- **A 0.3.0 client against a 0.2.0 server** sends its hello ping, receives a
  plain pong from the 0.2.0 server, falls back to protocol version 1
  (`Client::version() == 1`), and completes every 0.2.0 call without sending
  version-2 frames (D391).

`crates/zero-rs/tests/fixtures/0.2.0/make.sh` (`cross` and `against`, run by
`scripts/nightly.sh` `upgrade`) builds both releases and exercises both
directions over loopback.

### Replication groups and rolling upgrades

- **0.2.0 to 0.3.0 upgrades all at once.** Zero-rs 0.2.0 has no replication
  groups and no peer protocol hello. Zero-rs 0.3.0 speaks only its own peer
  protocol version (`Versions::RELEASED`, version 2), so a group cannot run
  with a mix of 0.2.0 and 0.3.0 nodes.
- **Rolling node-by-node upgrades from the release after 0.3.0.** Starting
  with the release after 0.3.0, each minor release speaks both its own peer
  protocol version and the previous minor release's version (`v - 1..=v`). A
  running group supports a **difference of at most one consecutive minor
  version** while upgrading one node at a time: first upgrade every replica
  to the new release (which speaks both versions), and only once every
  replica is on the new release may a later minor drop the older version.
  Skipping a minor release leaves a link with no shared version; that link
  is refused once at hello (`versions_refused`) until one end restarts with
  an overlapping range.
- **Unknown peer tags in mixed-version runs.** Under the simulator's
  mixed-version mode (`ClusterConfig::mixed_versions`), a peer-protocol
  frame whose message tag is unknown to the receiving replica's version is
  dropped and counted in `ClusterReport::unknown_tags` instead of recording
  `ClusterRule::Anomaly`, while malformed frames of known tags remain
  anomalies.

## Placement and partitions

- **The partition count is fixed when a deployment is formatted.** Partitions
  are not split or merged, and a key's partition never changes unless the
  application's router names another.
- **There are no transactions across partitions.** A command touches one
  partition, the one that owns its routing key.
- **No partition move starts by itself on load.** Every move of a partition
  between nodes is initiated explicitly by an operator or operator tooling;
  zero-rs never rebalances or migrates partitions automatically.

## Cryptographic erasure

When an application wraps its partition state with per-scope sealing and
commits an erasure record at position `q` naming a placement key through
`App::erases`:

- **Subscriber delivery.** A subscriber receives every fact published under its
  topic whose placement key matches the command's placement key byte for byte,
  except facts erased by a later committed erasure record, which are skipped
  during catch-up and view projection.
- **Key destruction bound.** When an `EraseKeyStore` (such as
  `KeyRingEraseStore`) is attached to `Runtime` via `Builder::erase_key_store`,
  each partition's durable erasure gate tombstones an erased placement key's
  scope key once `q` reaches the durable commit point (never prematurely on
  replicated-memory acknowledgement alone) and wipes and destroys the key
  material once every group member's reported replay low-water mark passes `q`
  (or the single-node partition's settled checkpoint passes `q`), or at most
  `RuntimeConfig::erase_deadline` (default 24 hours) after `q` becomes durable,
  whichever comes first (D656).
- **Lagging reads before `q`.** Before an erasure position `q`, a replica that
  skipped erased facts may differ in that placement key only; a read on a
  replica behind an erasure may show the erased data without its last changes.
  At `q` and every position after `q`, saved partition state (application
  state, idempotency table, and durable timers) and placement-keyed blob pins
  converge byte for byte.
- **Values-only boundary.** Cryptographic erasure covers sealed values only
  (facts, replies, and tombstoned scopes' data). Routing keys and timer keys
  remain in plain text in logs, archives, and store keys, so layers above must
  keep personal data out of keys. Repeated idempotent commands decided before
  `q` under an erased placement key return `ReplyErased` to clients advertising
  `CAP_REPLY_ERASED` and `Internal` (code 12) to earlier clients.
- **Blobs an erasure releases.** When the pin follower reaches `q`, it drops
  the blob pins recorded under the erased placement key. A blob no other
  recorded pin holds is removed only by a sweep, once the horizon has passed
  the later of the time of `q` and the expiry of every upload of the blob
  answered so far (D626). A fact decided before that, whether before or
  after `q`, that names the blob keeps it for good again, and so does an
  upload answered after the release and named in time. A command decided
  after a release that names a blob without uploading it within `blob_ttl`
  may find it gone. A blob store that may hold blobs named with no recorded
  pin removes none on erasure: one that kept a blob for good by `finish` or
  `pin`, one whose runtime found records released from the log unpinned,
  and one written by an earlier version.
- **Replica recovery behind `q`.** A live group member that falls behind an
  erasure whose key was tombstoned or destroyed returns via peer snapshot or
  checkpoint install at or past `q` rather than replaying across the destroyed
  key. Single-node replay and offline archive restores skip erased pre-`q`
  facts and verify that record `q` names every pending placement key,
  persisting pending expectations in `pending_erasures.bin` beside each
  partition checkpoint with no entry-count cap.

## What is not promised

- **A runtime built without `Builder::group` is one node:** a disk that is
  lost takes its partitions' history with it.
- **An answer from replicated memory across a stop of every holder.** An
  answer from replicated memory survives every failure except the stop of
  every replica that holds it before its disk does, and the operator's
  restart of the partition while a replica that holds it is away; see
  "Answers from replicated memory (opt-in)".
- **Queries under `QueryMode::Lease` once the clocks drift beyond its bound,
  or a process pauses longer than its margin.** A primary whose clock runs
  slow enough may answer from a state the group has moved past; the
  simulator shows it (D385). Nor is changing the mode of a running group
  promised, other than by stopping it whole or keeping each replica down for
  `lease_duration` before it starts under `Quorum` (D382).
- **Damage to more than f replicas.** A batch damaged on every replica that
  held it cannot be repaired. If more than f replicas cannot trust their
  superblocks at once, the group may wait for good: there is no way yet for
  an operator to tell it what to trust (D311).
- **A write that a disk reports done and then loses, or puts in another
  place.** It can lose acknowledged commands even on one replica of a
  group.
- **A unit left as noise by the few writes that still go into a unit
  holding acknowledged bytes.** An open of a view store whose journal is of
  0.2, or laid out on a unit smaller than its directory's, writes the last
  record again in place, into a unit it shares with the records before
  it, as 0.2 did, until the store's first commit moves it to a new journal
  (D513, D514); and a replica writes the persist record of its batch file
  into the sector before the batch, in the batch's unit. A drive without
  power-loss protection that leaves such a unit as noise can cost what it
  held (D502).
- **A node whose disk is lost whole must be started without `new_group`.**
  Started with it, the node cannot be told from a new one: it is formatted
  afresh, and the group may lose what it acknowledged (D354).
- **A group without snapshots keeps its whole log.** With `snapshot_every`
  0, or an application that takes no snapshots, a replica keeps every batch
  its group committed, up to `max_batches` (2^20 batches by default); once
  its log is full, a primary refuses appends with `Overloaded` for good.
  Such a node also cannot take a snapshot from a peer: in a group whose
  other nodes release, it cannot come back once it is behind the first batch
  they keep (D355, D379).
- **A sink is not rebuilt from a peer, and a skipped view does not rebuild
  itself automatically.** A view whose position a replica's log no longer
  reaches (after a disk loss or a peer snapshot install past it) can be
  rebuilt online from a peer via `Runtime::rebuild_view` or
  `zr-ctl rebuild-view` (and `zr-ctl move` rebuilds `skipped_views` before
  promoting a learner; D563, D667, D678). A sink has no peer rebuild path, and
  any non-isolating view or sink left behind the log's first retained position
  holds nothing back while running, is reported failing, and causes a later
  start to refuse with `RuntimeError::Behind` until the operator rebuilds or
  removes it (D380).
- **What a partition held as a single node is not carried into a group**
  (D359).
- **A snapshot damaged on disk after the log was released behind it, when no
  peer holds a replacement.** When snapshots are enabled (`snapshot_every > 0`)
  and at least one reachable peer holds an intact snapshot covering the log
  base, the replica fetches a fresh snapshot from a peer (D541, D666) and
  steps down within `transfer_timeout` if elected primary before its standby
  can build an engine; when no peer can supply one (for example, in a
  single-member group or when every peer's snapshot was also lost), its standby
  cannot start until a peer with a snapshot joins or the node is rebuilt
  (D376).
- **An application without snapshots, or a runtime with `snapshot_every` 0,
  may not keep a primary once its log is long.** Each new primary then
  replays the whole log on the partition's thread before it serves, without
  ticking its replica meanwhile; a replay that outlasts the election timeout
  lets the others choose another primary, which does the same (D353).
- **Splitting, merging, or changing the partition count in place.** The count
  of partitions is fixed when a deployment is formatted; partitions are not
  split or merged, and a key's partition never changes unless the
  application's router names another.
- **There are no transactions across partitions.** A command touches one
  partition, the one that owns its routing key.
- **Automatic partition moves on load.** No partition move starts by itself;
  every move is initiated explicitly by an operator or operator tooling.
- **Latency figures are measurements, not promises.** They depend on the
  machine, the disk and the load. `zr-bench` measures them on yours.
- **Going back to 0.2 after this version has opened a data directory.**
  0.2 refuses the log from the first append on, a view after its first commit,
  a snapshot taken while the partition remembers an idempotency key with its
  scope, and an export once this version has opened it. After an open with
  nothing appended and no snapshot taken at the stop, the directory is as 0.2
  left it but for the export, and 0.2 opens the log and answers as before.
  With the default settings, it reads the partition count, a view before its
  first commit, the blobs and the snapshots of version 2 as this version
  wrote them: the nightly run has 0.2.0 read what this version writes and
  compare, store by store. What it does with blobs kept under tenant-keyed
  names or staged is under "Stores written by zero-rs 0.2". It cannot run on
  a directory this version has written to.
- **A group with a member that runs 0.2.** 0.2 has no groups: it cannot be
  a member of one, and nothing is promised of a group in which any node
  runs 0.2.
