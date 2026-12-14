# Changelog

## Unreleased

### Behaviour changes

- **RDMA peer links are off by default (`zero-rs-runtime`, D591):** `RdmaMode::Off` is now the default of `RdmaMode`, `RdmaConfig` and `LinkConfig`; set `RdmaMode::Auto` or `RdmaMode::On` to use RDMA. The links have not yet run on an InfiniBand or RoCE card.
- **The RDMA stand-in enforces completion-queue sizes (`zero-rs-io`):** a completion that finds its queue full leaves the queue in error and raises `IBV_EVENT_CQ_ERR`, as a device does.

### Documentation

- **Key destruction bound marked not yet provided (D592):** docs/GUARANTEES.md now says the standard runtime does not destroy an erased placement key's key on a schedule until issue #165 is fixed. D592 records the acceptance of the other guarantees RM-29 narrowed, and docs/WIRE.md and GUARANTEES.md now name refusals by `App::admit` and the archive's `Overloaded`; D593 and D594 record the deferred thread-model and snapshot-mode decisions.
- **Snapshot memory measured (D594):** `zr-bench snapshot-memory` and docs/BENCHMARKS.md, "Snapshot memory": snapshots on cost 2.01 times the state's memory with them off, about 2.65 at the peak while a snapshot is written; docs/SIZING.md now leaves room for the peak.

### Security fixes

- **`App::admit` judges every network subscribe (`zero-rs-gateway`, `zero-rs-server`, D-L1-1):** a subscribe or resume that no check named a principal for, as from a client the checks let in without a credential, is now put to `App::admit` with the empty caller instead of being put in place unjudged; only the embedding program's own `Handle::subscribe` and `Handle::subscribe_after` skip it. `ApplyCtx::end_subscriptions_for` with an empty caller now ends such subscriptions.
- **Unsubscribes and drops keep their order under the fair queue and priority admission (`zero-rs-runtime`, D-L1-2):** with `RuntimeConfig::drr` or `RuntimeConfig::priority_admission` set, an unsubscribe or a drop now reaches the engine after the subscribe it ends, whatever namespace or class the subscribe was staged in, so the subscription ends.
- **Unsubscribes and drops are not staged behind full queues (`zero-rs-runtime`, D-L1-2):** with `RuntimeConfig::drr` or `RuntimeConfig::priority_admission` set, an unsubscribe is no longer refused `Overloaded` while its subscription stays, and a drop is no longer let go, when the staging queues are full.
- **Dropping a multishot receive ring waits for its receives to end (`zero-rs-io`):** dropping `UringRecvRing` now cancels every armed receive and frees the buffer memory only after the kernel has posted each one's last completion; dropped on another thread, or when that cannot be seen within one second, it leaks the memory instead (D-L7-1).
- **Stateless TLS ticket keys roll on a clock (`zero-rs-transport`):** `Aes256GcmTicketer`, and so the configurations from `server_config_with_resumption` and `server_config_from_with_resumption`, now rolls its key every half `ticket_lifetime_secs` and drops a key once it is a lifetime old, so a ticket resumes for at most its lifetime; keys after the first come from the operating system. Added `Aes256GcmTicketer::with_clock`, `server_config_with_resumption_clock` and `server_config_from_with_resumption_clock` to inject the clock and the source of every key (D-L7-2).
- **The fast-resume TLS configuration refuses a full handshake (`zero-rs-transport`):** a `TlsClientLink` on the second configuration of `fast_resumption_client_config` now fails with `CloseReason::Failed` right after the server's hello when the server does not resume, instead of completing a full X25519-only handshake, and stores no ticket from that server; the caller connects again with the first configuration. The QUIC client refuses that configuration (D-L7-3).
- **Unsealed shared-memory mappings go only to peers of the server's own user (`zero-rs-io`, `zero-rs-transport`, `zero-rs-server`):** where a server's mapping cannot be sealed against truncation (every platform but Linux, and any `dir`), the shared-memory handshake now refuses a peer whose UID differs from the server's effective UID, whatever `PeerUidRule` says, so a client cannot end the server with `SIGBUS`. Off Linux, a server with `shm_path` set refuses to start unless `shm_peer_uid` admits only its own user. Added `ShmRawServerConfig::check_peer_uid` (D-L7-4).
- **A replica's log in segments makes the end of its log durable at start (`zero-rs-store`, D-L5A-1):** after a data sync of the log failed, a start on the same machine wrote nothing and could report as durable frames that sat only in the page cache. The start now writes the frames after the last mark again and syncs them before it reports them.
- **A new replica's log in segments draws its seal secret at random (`zero-rs-runtime`, `zero-rs-wal`, D-L5A-2):** without `GroupConfig::with_segment_secret`, the secret was derived from the cluster id, the partition and the routing key, which clients of a `tell_routing` listener are told. It is now drawn at random at the log's first start and recorded in the superblock before the first segment is written. Logs written by 0.3.1 open as before and keep their secret. New function `zr_wal::read_superblock_segment_secret`.
- **A new disk view draws its journal secret at random (`zero-rs-store`, D-L5A-3):** under the default configuration, the journal of a view was sealed under the secret 0, so a value could pass for a record after a torn commit. A `journal_secret` of 0 now sets none: a new view draws one at random and records it in its manifest, and a view that exists opens under the one it recorded. Views made by 0.3.1 under the default keep 0 and open as before.
- **A sealed run refuses a block of another scope (`zero-rs-state`, D-L5A-4):** a block sealed under another scope for the same run id and slot was read as part of the run. Every block read through a `SealedRun` must now be of the run's scope, or the read fails with the new `BlockSealError::ScopeMismatch`.
- **An upload open during a membership change keeps needing the proposed members (`zero-rs-cluster`, D-L3-1):** a blob upload that was open while a membership change was registered is answered only once a quorum of the proposed member set holds it too, also after the change is dropped or the primary steps down. Before, an upload could be answered on the old member set alone in the moment between the two halves of a step-down. A primary that drops a change and stays primary now answers such an upload once both sets have their quorum, or refuses it with `Overloaded` at its deadline.
- **Placement gossip keeps node entries only for nodes the fleet names (`zero-rs-runtime`, `zero-rs-core`, D-L3-2):** a node keeps a node's placement entry only for itself, its link peers and the members that partition entries name, and for at most `GossipConfig::max_nodes` nodes (default 4,096); other node entries a peer sends are dropped and counted in `GossipStats` (`nodes_dropped_unknown`, `nodes_dropped_at_limit`, `nodes_pruned`). Gossip is sent only to link peers, and a link's protocol version is read with one lookup (`PeerLinks::version`). Before, a peer could add an entry for any node number, and every node then kept it and addressed later gossip to it. `GossipConfig` gains the field `max_nodes`: a struct literal without `..GossipConfig::default()` must name it. `placement::Table` gains `node_count` and `retain_nodes`. See docs/OPERATIONS.md, "Fleet TLS naming and plain peer link boundaries".
- **Delta sync takes a batch cursor only as far as the records sent with it (`zero-rs-cluster`, D-L3-3):** a `DeltaSyncSession` moves its own cursor for an origin only up to the records the sending peer sent of that origin in the same wave, or all the way for the peer's own origin; the rest of a batch cursor is kept for that peer's link and told back to that peer only. Before, a batch cursor for any origin and sequence was merged as sent, and the session then dropped that origin's records from every peer. The maps kept for one peer hold at most `DeltaSyncConfig::max_peer_cursors` origins (default 65,536). `DeltaSyncConfig` gains `max_peer_cursors` and `with_max_peer_cursors`, `DeltaSyncStats` gains `cursors_unproven` and `peer_cursors_dropped` (a struct literal of either must name the new fields), and `DeltaSyncSession::reset_peer_cursors` is new. See docs/OPERATIONS.md, "In-process stats structs".
- **Delta sync works with more than 4,096 origins (`zero-rs-cluster`, D-L3-4):** a `DeltaSyncSession` that holds cursors for more origins than one message carries (4,096) sends a part of the list in each hello, pull request and acknowledgement, the origins its peer has just sent first and the others in turn, and a wave that closes with more cursors than one batch holds ends with batches of cursors only. Before, such a session produced messages and batches its own codec refused, so it could open no link and acknowledge no batch. The message bytes are unchanged.
- **Delta sync bounds how far ahead a peer's timestamp may be (`zero-rs-cluster`, `zero-rs-base`, D-L3-5):** a `DeltaSyncSession` refuses a hello, and a whole batch, that holds a timestamp more than `DeltaSyncConfig::max_clock_drift_us` ahead of the local wall time (default five minutes; `u64::MAX` sets no bound), and its clock does not move; an acknowledgement stamped that far ahead is taken without its timestamp. Before, every timestamp a peer sent was merged into the session's clock, however far ahead. Timestamps in the past are taken as before. **Behaviour change:** a session that relied on taking records stamped more than five minutes ahead must set `max_clock_drift_us`. `DeltaSyncConfig` gains `max_clock_drift_us` and `with_max_clock_drift_us`, `DeltaSyncStats` gains `clock_drift_refused` (a struct literal of either must name the new field), and `DEFAULT_DELTA_MAX_CLOCK_DRIFT_US` and `HlcClock::max_drift_us` are new. `HlcClock` now stays at its highest timestamp instead of setting its logical counter back to 0 there. See docs/OPERATIONS.md, "In-process stats structs".
- **A breach of a timer limit by timers `apply` did not declare stops the partition (`zero-rs-engine`, D-L2-1):** for an application without tables, such a breach leaves part of the record in the state. The engine now writes what was decided before it, records a timer whose command it was as fired with nothing else, and stops once that is durable, with a reason that names the limit, so the stop is reported and a restart comes back without the timer. It used to refuse everything without stopping, keep reporting its overdue timers, which kept its thread from sleeping, and fire the same timer into the same breach after every restart.
- **A timer whose command breaks a limit of one record fires once (`zero-rs-engine`):** for an application with tables, such a timer is now recorded as fired with nothing else, counted in `timers_dropped`, in the batch before the engine takes its state again from its standby. It used to stay due, so the engine ran the same command again after every copy and asked for another, with no other timer fired and no request set aside run again meanwhile, also after a restart.
- **The engine's table hashes keys under a secret (`zero-rs-engine`, D-L2-2):** the hash index of the engine's table and the priorities of its ordered index now come from SipHash-1-3 under 128 bits drawn from the operating system once per process, in place of an unkeyed hash. Keys chosen against the unkeyed hash could make the ordered index of a table read by range one path as long as the table, walked by recursion on the partition thread and deep enough to overflow its stack, and make the hash index one long run.
- **An unsubscribe or a drop ends a subscribe set aside while its rows load (`zero-rs-engine`, D-L2-3):** for an application with tables, a subscribe waiting for the rows its `App::admit` reads, or behind another request of its key, is now refused `NotFound` at once when an unsubscribe or a drop of its token comes, and is never admitted; the unsubscribe is answered `Unsubscribed` after it. The end used to leave it waiting, and the subscription was put in place once the rows came in, with nothing left to end it.
- **Request heads count against the memory budget (`zero-rs-h2`, `zero-rs-h3`, `zero-rs-http`, D-L4-1):** the head of a request kept while its body arrives, and on HTTP/3 the part of a header section that has arrived, are now charged to the connection's share of `ServerConfig::memory_budget`; a request that finds no room is answered 503 with `retry-after: 1`. Added `HttpRequest::head_bytes`.

## 0.3.1 — 2026-12-09

`0.3.1` supersedes `0.3.0` as the release following `0.2.0` and includes all `0.3.0` and `0.3.1` changes below.

### 0.3.1 highlights

#### Additions and behaviour changes

- **Injectable entropy, 128-bit sortable IDs, and non-overflowing HLC (`zero-rs-base`):** Added dyn-compatible `Entropy` (`OsEntropy` backed by `getrandom` and deterministic `SimRng` for simulation), big-endian sortable 128-bit `NamespaceId`, `KeyScopeId`, and `NodeId` identifiers, and non-overflowing `HlcClock` / `HlcTimestamp` (`u64` physical microseconds, `u32` logical counter with overflow carry, `u64` node tie-breaker, and `HlcDriftError`).
- **`aws-lc-rs` cryptography, hybrid post-quantum TLS 1.3, 256-bit PSK resumption, `ML-DSA-65`/classical signatures, and Dual-CA hot-reload (`zero-rs-transport`, `zero-rs-wire`, `zero-rs-seal`, `zero-rs-auth`, `zero-rs-server`):** Migrated workspace TLS, AEAD, HMAC, and HKDF primitives to `aws-lc-rs` with injectable `Entropy`; added `TlsProfile::{HybridPq, HybridPq256, Classical}` prioritizing `X25519MLKEM768` with classical ECDHE fallback and stateless 256-bit `Aes256GcmTicketer` / `TlsSessionResumptionConfig` session resumption; added NIST FIPS 204 `MlDsa65KeyPair` alongside `Ed25519KeyPair`, `Es256KeyPair`, and `Rs256KeyPair` (`SignatureAlg`, `verify_signature`); and added atomic Dual-CA hot-reload (`ClientIdentity`, `ServerRoots::dual_ca`, `mutual_client_config_from`) without dropping open connections.
- **Multi-scope key ring, two-layer block sealing, per-record salt erasure, lazy compaction re-encryption, and scope withholding (`zero-rs-seal`, `zero-rs-state`, `zero-rs-wire`):** Added `MultiScopeKeyRing` indexed by `(NamespaceId, KeyScopeId, key_gen)`, Layer-1 whole-block encryption (`BlockSealer`, `SealedRun`, 43-byte `SealedFrameHeader` / `BlockSealHeader`), Layer-2 HKDF-SHA256 per-record subkey derivation via `SaltResolver` with typed `SealOpenError::RecordErased` and canonical `ZRE1` erased-record markers, lazy compaction re-encryption (`raise_floor`, `retire_below_floor`, `compact_sealed_runs`), and isolated single-scope withholding (`revoke_or_withhold`, `SetAside::Withheld`).
- **Causal WAL envelopes and two-phase VSR superblock rolling upgrades (`zero-rs-wal`, `zero-rs-wire`, `zero-rs-cluster`, `zero-rs-engine`):** Added canonical CRC-32C-protected `CausalEnvelope` (`ZREN`, 108–116 bytes) carrying `schema_ver`, `namespace_id`, `hlc_ts`, `origin_node`, `origin_seq`, 256-bit `idempotency_key`, and optional `base_cursor` alongside skippable `CAUSAL_ENVELOPE_FRAME` (`0x81`) framing and `CausalCommand` / `CommandMeta`; persisted `SuperblockWireVersions` (`min_supported_ver`, `active_wire_ver`) in the WAL superblock with `PeerWireCaps`, `WireVersionPolicy`, and `RollingUpgradeState` for mixed-cluster decode-both/emit-old upgrades, quorum-wide Phase 2 activation, and `WireVersionRefusal::PeerTooOld` refusal.
- **Non-blocking WAL observer tap and resumable catch-up (`zero-rs-engine`, `zero-rs-runtime`):** Added O(1) bounded ring taps (`WalObserver`, `BoundedObserverTap`, `observer_channel`) that never block or backpressure WAL appends or consensus commits, latching `ObserverEvent::ObserverLagged` on overflow for resumable resynchronization via `ObserverCatchUp`, `StateCatchUpReader`, and `ObserverWorker`.
- **Per-namespace zero-allocation Deficit Round-Robin fair queuing (`zero-rs-base`, `zero-rs-runtime`):** Added pre-allocated Shreedhar-Varghese `DrrScheduler`, `TaggedCommand`, and `PartitionDrr` (configured via `RuntimeConfig::drr`) providing O(1), zero-allocation per-`NamespaceId` scheduling fairness across active tenants.
- **Disk-backed budgeted durable timer wheel (`zero-rs-state`, `zero-rs-engine`):** Added time-ordered `DiskTimerWheel` (`timer:<fire_at_ms><timer_id>` plus O(1) `timer_id:` cancel index) keeping only the configured prefetch horizon hot in RAM and enforcing strict per-tick CPU and count budgets (`TimerBudgetConfig`, `EngineConfig::timer_budget`, default 200 µs/tick) with durable exactly-once deletion.
- **TTL-bounded idempotency store with Bloom filter and disk spillover (`zero-rs-state`, `zero-rs-engine`):** Added `TtlIdempotencyStore` and `EngineTtlIdem` combining a fixed-capacity hot RAM ring and partitioned `CountingBloomFilter` for O(1) negative lookups with automatic `zr-state` spillover (`idem:` / `idem_exp:`) and bounded batch expiration.
- **Zero-allocation secondary index prefix scanning (`zero-rs-state`):** Added `PrefixScan`, `PrefixCursor`, `PrefixKey`, `PrefixMemTable`, and caller-owned `PrefixScratch` merging memtables with sealed runs (including encrypted runs via `DecryptingBlocks`) in sorted order with zero steady-state heap allocations per entry.
- **`io_uring` provided-buffer multishot receive and startup-probed Linux `kTLS` with slab-pooled fallback (`zero-rs-io`):** Added `UringRecvRing`, `ProvidedBufPool`, and RAII `BufLease` backed by `IORING_OP_PROVIDE_BUFFERS` and `IORING_RECV_MULTISHOT` so idle connections hold zero read buffers; added startup `probe_ktls_support` (Linux `>= 6.1`, `tls` module / `TCP_ULP="tls"`) with `TlsBufferSlab` fallback holding zero idle TLS record buffer bytes per connection.
- **Encode-once `SharedFrame` WebSocket fan-out and lock-free hard ingress overload shedding (`zero-rs-web`, `zero-rs-runtime`, `zero-rs-server`):** Added immutable `SharedFrame` (`Arc<[u8]>`) single-encode WebSocket broadcast over `KtlsDirectSink` or shared-scratch `ScratchTlsRecipient`; added lock-free `IngressGate` and `EdgeIngressShedder` shedding immediately at `max_depth` with HTTP `503 Service Unavailable` (`Retry-After` / `Zr-Retry-After-Ms`), `RefusalCode::Overloaded`, or RFC 6455 Close `1013`.
- **Off-WAL content-addressed `BlobRef` storage and sealed WAL segment WORM archive callbacks (`zero-rs-blob`, `zero-rs-wal`):** Added fixed 76-byte `BlobRef` and verified `ContentAddressedBlobStore` keeping large payloads off WAL and consensus frames; added immutable CRC-32C/SHA-256 `SealedWalSegment` (`ZRWS`) emission via `WalArchiveCallback`, `DirWormArchive`, and `MemWormArchive` with WORM overwrite rejection and verified `replay_archived_segments` for point-in-time recovery.
- **Bidirectional causal WAL delta streaming (`zero-rs-wal`, `zero-rs-cluster`):** Added sans-IO `DeltaSyncPeer` and `DeltaSyncSession` with canonical 44-byte resumable `DeltaCursor`s, `DeltaScopeFilter`, pre-upload `LastWriteWinsCompactor`, bounded duplicate suppression, HLC convergence, and `ZRDB` `N-2..=N` (wire versions 1–3) negotiated batch framing.
- **Priority admission control and storage watermark backpressure (`zero-rs-runtime`, `zero-rs-wal`, `zero-rs-blob`):** Added `PriorityAdmissionController` (`RuntimeConfig::priority_admission`) hard-capping background catch-up work to `<= 30%` of partition tick budget while online traffic is active; added `StorageWatermarkMonitor` (80% warn / 90% shed with 2% hysteresis) integrated with `EvictableBlobCache` / `BlobEvictingWatermarkListener` LRU eviction and `WatermarkedWal` / `WatermarkedBlobStore` non-critical write shedding.
- **Per-namespace live migration, freeze fencing, and cluster-wide read-only epoch fencing (`zero-rs-state`, `zero-rs-runtime`, `zero-rs-cluster`):** Added filtered per-`NamespaceId` snapshot export, atomic import with WAL delta replay, and drop with physical compaction reclamation (`export_namespace_snapshot`, `import_namespace_snapshot`, `drop_namespace`, `migrate_namespace`, `NamespacePartition`); added `NamespaceFenceTable` (`MovedOrFrozen`) for per-namespace cutover freezing and monotonic cluster-wide `ReadOnlyFence` / `ClusterWriteFence` (`FencedReadOnly`) blocking all write paths before DR promotion.

#### Breaking API changes (0.3.1)

- **`zero-rs-engine`:**
  - `zero-rs-engine::EngineConfig` gained `timer_budget`.
- **`zero-rs-runtime`:**
  - `zero-rs-runtime::RuntimeConfig` gained `drr` and `priority_admission`.

### 0.3.0

#### Behaviour changes

- The native protocol has the reply `Withheld` (tag 17) and the capability `CAP_WITHHELD` (bit 5), which this version's client and server both name: in place of the reply to a command that was carried out, when that reply is longer than the client takes, a client that names it is sent the command's position and the reply's length, and is no longer refused with `Internal`, whose outcome it could not know. `Reply` gains the variant, so a match on it without a wildcard arm must name it.
- A server takes the first `STORE_BLOB` over its limit on a connection, up to twice the limit, and refuses it alone with `TooLarge`; a longer one, or a second, ends the connection at its header with a `GOAWAY` that names the limit. It took any up to four times the limit before. A `MESSAGE` is taken up to four times its limit as before.
- Every reader of the `var` form, in the log, a snapshot, a frame, a hello and a message, says whether it refused an integer that ends early, one not in its shortest form or one past 64 bits; `zero_rs_core::record::read_var` and `VarRefusal` give the same to other code.
- The native protocol's server hello gains three fields: 9, the number of partitions, on every connection; 11, the idle timeout in milliseconds, on every connection; and 10, how keys are placed (`RoutingHash`: a scheme byte, then its key), only on the listeners named in the new `ServerConfig::tell_routing`, which are none by default. `Partitioner::with_routing_hash` places keys as a hello told, and `Handle::routing_hash` gives what such a listener tells. The client holds its keepalive interval to a third of the idle timeout the hello gives, or of 60 seconds where it gives none, so an interval set above 20 seconds is now held to 20 at a server that does not say.
- Where HTTP, MQTT, SMTP or JMAP carries no idempotency key of its own, the gateway derives the key with the derivation key of the routing seed, so no client can compute it and one value sent over two protocols gives two keys; a directory made before seeds derives keys as 0.2.0 did. A binding now hands the gateway what the key is derived from (`Message::idem_input`), and `Backend` has a required method `derive_idem`. The public functions `idem_key` of the web, MQTT and SMTP bindings are gone; SMTP's `idem_input` gives what its key is derived from.
- A data directory that zero-rs 0.2.0 wrote is kept in the repository; every commit's tests open it, check that it answers what 0.2.0 answered, and write to it, and a nightly step has 0.2.0 read what this version writes.
- A partition's snapshot of a version this build does not read is refused with the version it has and the versions that are read.
- An open of a log closed in order that has nothing else to write leaves the close record in place; the first append removes it, before its batch. An open that appends nothing, or that a later check refuses, leaves the log as it was.
- A replica that steps down names in its `NotLeader` refusals the same leader as the committed route it attaches, and a member that has stopped still attaches the partition, the leader and the route to the `NotLeader` refusals it gives, so a client is no longer sent one node in the hint and another in the route.
- A retired replica is strictly passive: it sends only notices of its epoch and replies to what it is asked, and runs no timers, retries, scrubbing, recovery, repair or sync.
- `GET /admin/members/<partition>` gains `settling`, true while the replica crosses an epoch or still loads an open membership entry it inherited, and `durable_log_view`, the highest view of the current epoch whose log its superblock durably anchors, or null; `MembersInfo` gains the same two fields, `Replica::durable_log_view` gives the second, and `placement::MemberState` gains `leader_settling` and `view_durable`.
- `MoveStep::next`, `give_up` and `cancel` wait for a settled primary, and drop the learner of a move while its source is still a member only once a majority of the members report that primary's view as their `durable_log_view`. `zr-ctl move` with a cancel waits for a leader where there is none, and takes a source that has been replaced by a replica of another stint as already forgotten.
- With memory acknowledgements, a replica whose damaged log leads every whole log is no longer passed over by the automatic loss waiver; only the operator's `accept_loss` may drop what that log holds past the others.
- A replica trusts the incarnation its superblock records only until its log is next truncated; a recovering voting member is not settled until the superblock that anchors it is durable; and the scan of a segment checks the body of every incarnation entry against its checksum, so a damaged one is repaired and not read as whole.

#### Breaking API changes

Every breaking change since `v0.2.0` across published workspace crates (verified by `scripts/gate.sh api`):

- **`zero-rs-auth`:**
  - `zero-rs-auth::AclError` gained the `Unsubscribe` and `Tenant` variants.
  - `zero-rs-auth::ClaimsError` gained the `Audience` variant and is now `#[non_exhaustive]`.
  - `zero-rs-auth::TokenError` gained the `IssuedLater`, `WrongAudience`, `Revoked`, `TooLongLived`, and `MissingClaims` variants and is now `#[non_exhaustive]`.
- **`zero-rs-blob`:**
  - `zero-rs-blob::BlobConfig` gained fields for open-read limits, tenant scoping, staging caps, verification, and counted-tenant limits (`max_open_reads`, `scope`, `max_staged`, `max_staged_bytes`, `verify_on_read`, `read_back`, `max_staged_per_tenant`, `max_staged_bytes_per_tenant`, `max_added_bytes_per_tenant`, `max_counted_tenants`).
- **`zero-rs-client`:**
  - `zero-rs-client::ClientError` replaced the re-export of `zero-rs-wire::ClientError` with a distinct client-level error enum.
- **`zero-rs-core`:**
  - `App` codec, publish, and snapshot methods changed signatures to pass binding context (`CodecCtx`, `SnapshotCtx`) and `Publish` / `DecodeOutcome`: `zero-rs-core::App::publish`, `zero-rs-core::App::encode_fact`, `zero-rs-core::App::decode_fact`, `zero-rs-core::App::encode_reply`, `zero-rs-core::App::decode_reply`, `zero-rs-core::App::snapshot`, and `zero-rs-core::App::restore`.
  - `zero-rs-core::Hooks::before_decide` now borrows `&A::Command` and returns `Result<Option<A::Command>, A::Rejection>` instead of mutating `&mut A::Command`.
  - Context and outcome structs gained fields and/or `#[non_exhaustive]`: `zero-rs-core::ApplyCtx` (`store`, `sub_ends`), `zero-rs-core::DecideCtx` (`store`), `zero-rs-core::QueryCtx` (`store`), `zero-rs-core::Committed`, `zero-rs-core::Timer`, and `zero-rs-core::Refusal` (`leader`, `incarnation`, `boundary`, `partition`, `route`).
  - `zero-rs-core::RefusalCode` gained `NotLeader`, `PositionLost`, `NotCaughtUp`, `Damaged`, `Unavailable`, `Moved`, and `Unknown` and is now `#[non_exhaustive]`.
  - `zero-rs-core::LogError` gained `SteppedDown`; `zero-rs-core::StoreError` gained `Full`.
- **`zero-rs-engine`:**
  - `zero-rs-engine::Engine::query` now takes `query: A::Query` by value instead of `&A::Query`.
  - `zero-rs-engine::ViewFollower::new` gained the `partition: PartitionId` parameter.
  - `zero-rs-engine::Caller` is now `#[non_exhaustive]`.
  - `zero-rs-engine::EngineConfig` and `zero-rs-engine::EngineStats` gained fields for state tables, idempotency scoping, catch-up, timers, parking, and partition rules.
  - `zero-rs-engine::EngineError` gained `Poisoned` and `LogTooSmall`.
  - `zero-rs-engine::Outcome` is now `#[non_exhaustive]`, gained `Durable`, `Boundaries`, and `ReplyErased`, and updated `zero-rs-engine::Outcome::Subscribed` (`mark: Mark`), `zero-rs-engine::Outcome::Push` (`place: Place`), and `zero-rs-engine::Outcome::Ended` (`refusal: Box<Refusal>`).
- **`zero-rs-gateway`:**
  - `Backend` gained tenant parameters on `zero-rs-gateway::Backend::store_blob` and `zero-rs-gateway::Backend::load_blob`, and a new required method `zero-rs-gateway::Backend::derive_idem`.
  - `Dispatch` gained the required method `zero-rs-gateway::Dispatch::judge`.
  - `zero-rs-gateway::Message` is now `#[non_exhaustive]`, gained `idem_input`, `after_incarnation`, and `promise`, and changed `zero-rs-gateway::Message.after` from `Option<Position>` to `Option<After>`.
  - `zero-rs-gateway::ConnInfo` gained `verified_name` and `client_certificate`; `zero-rs-gateway::Outbound` gained `promised`; `zero-rs-gateway::testing::Recorder` gained `judged`, `caller`, and `finished`.
  - `zero-rs-gateway::Kind` gained `WaitDurable` and `Boundaries`.
  - `zero-rs-gateway::Reply` gained `Durable`, `Boundaries`, `Withheld`, and `ReplyErased`, and updated `zero-rs-gateway::Reply::Subscribed` (`mark: Mark`) and `zero-rs-gateway::Reply::Push` (`place: Place`).
- **`zero-rs-h1` & `zero-rs-h2`:**
  - `zero-rs-h1::H1Config` and `zero-rs-h2::H2Config` gained `min_rate`.
- **`zero-rs-http`:**
  - `zero-rs-http::HttpHandler::body_limit` gained the `stream: u64` parameter.
  - `zero-rs-http::Step` gained `Judge`, and `zero-rs-http::Step::Events` changed from `{ message: Message }` to `{ messages: Vec<Message>, stream: EventStream }`.
- **`zero-rs-io`:**
  - `Dir` gained required methods `zero-rs-io::Dir::lock`, `zero-rs-io::Dir::lock_anywhere`, and `zero-rs-io::Dir::write_unit`; `File` gained required method `zero-rs-io::File::write_unit`.
  - `zero-rs-io::Faults`, `zero-rs-io::SimStats` (now also `#[non_exhaustive]`), and `zero-rs-io::StdOptions` gained fields for fault injection, direct I/O, write units, and pipelined syncs.
- **`zero-rs-jmap`:**
  - `zero-rs-jmap::JmapConfig` gained `session_per_caller` and `state_topic`.
- **`zero-rs-mqtt`:**
  - Removed `zero-rs-mqtt::idem_key` (idempotency keys are derived by the gateway).
  - `zero-rs-mqtt::MqttConfig` gained `min_rate`, `idle_timeout`, `require_credential`, `max_unacknowledged`, and `sessions`.
  - `zero-rs-mqtt::codec::DecodeError` gained `TooManyFilters`.
- **`zero-rs-runtime`:**
  - `Storage` gained required methods `zero-rs-runtime::Storage::lock` and `zero-rs-runtime::Storage::runs`.
  - `zero-rs-runtime::Origin` is now `#[non_exhaustive]`, changed `zero-rs-runtime::Origin.key`, `zero-rs-runtime::Origin.principal`, and `zero-rs-runtime::Origin.tenant` from `Bytes` to `SmallBytes`, and updated `zero-rs-runtime::Origin::key` to accept `impl Into<SmallBytes>`.
  - Routing key arguments changed to `impl Into<SmallBytes>` on `zero-rs-runtime::EdgePort::drop_subscription`, `zero-rs-runtime::EdgePort::signal`, `zero-rs-runtime::EdgePort::subscribe`, `zero-rs-runtime::EdgePort::unsubscribe`, `zero-rs-runtime::Handle::command`, `zero-rs-runtime::Handle::command_once`, `zero-rs-runtime::Handle::query`, `zero-rs-runtime::Handle::query_after`, `zero-rs-runtime::Handle::signal`, and `zero-rs-runtime::Handle::subscribe`.
  - `zero-rs-runtime::EdgePort::sleep` now takes `&mut self`.
  - `zero-rs-runtime::Health` gained operational health fields and is now `#[non_exhaustive]`.
  - `zero-rs-runtime::RuntimeConfig` gained fields for profiles, memory pinning, disk state/views, scrubbing, lag limits, sinks, and log pipelining.
  - `zero-rs-runtime::RuntimeError` gained `Cluster`, `Pin`, `StorageInUse`, and `StorageNotLocal`.
- **`zero-rs-seal`:**
  - `zero-rs-seal::CounterNonces::new` is now crate-private (`pub(crate)`), replaced by `CounterNonces::seeded_by_os()`.
  - `zero-rs-seal::Sealed::new` moved behind `#[cfg(any(test, feature = "testing"))]`, replaced by `Sealed::seeded_by_os()`.
  - Removed `zero-rs-seal::SealError::NotAppended`.
- **`zero-rs-server`:**
  - `zero-rs-server::ServerConfig` gained listener, routing, TLS/client-auth, admin, HTTP/3, shared-memory, and partition-attachment fields.
  - `zero-rs-server::TlsSettings` gained private fields for file-backed reloading, SNI tables, client/admin roots, and session cache sizing (constructed via its constructor methods).
- **`zero-rs-sim`:**
  - `zero-rs-sim::SimConfig` gained `direct_align`, `write_unit`, `reuse_segments`, and `writes_in_flight`; `zero-rs-sim::SimError` gained `Unreadable`.
  - `zero-rs-sim::World::query` now takes `query: A::Query` by value; `zero-rs-sim::World::engine` and `zero-rs-sim::World::engine_mut` now return `Engine<A, u64, H>` reflecting the hooks type parameter `H`.
- **`zero-rs-sinks`:**
  - `zero-rs-sinks::JsonlConfig` gained `accept_gaps`.
- **`zero-rs-smtp`:**
  - Removed `zero-rs-smtp::idem_key` (replaced by `idem_input` with gateway derivation).
  - `zero-rs-smtp::SmtpConfig` gained `oversize_margin`, `min_rate`, `max_data_line`, `max_messages`, `max_commands`, and `max_session_time`.
- **`zero-rs-store`:**
  - `zero-rs-store::ViewConfig` gained `scan_page_bytes`, `compact_step_bytes`, `max_pending_bytes`, and `max_apply_entries`.
- **`zero-rs-testkit`:**
  - `zero-rs-testkit::ledger::Command` gained `Memo`; `zero-rs-testkit::stores::StepKind` gained `BeginDirSync`.
- **`zero-rs-transport`:**
  - `ByteLink` gained required methods `zero-rs-transport::ByteLink::buffered` and `zero-rs-transport::ByteLink::write_output`.
- **`zero-rs-wal`:**
  - `zero-rs-wal::WalConfig` gained `reuse_segments` and `writes_in_flight`.
- **`zero-rs-web`:**
  - Removed `zero-rs-web::idem_key` and `zero-rs-web::plain::idem_key` (idempotency keys are derived by the gateway).
  - `zero-rs-web::PlainConfig` gained `command_content_type` and `event_ids`.
- **`zero-rs-wire`:**
  - `zero-rs-wire::VERSION` bumped from `1` to `2`; `zero-rs-wire::frame::DEFAULT_MAX_FRAME` increased to `(1 << 20) + (16 << 10)` and `zero-rs-wire::frame::DEFAULT_MAX_BLOB_FRAME` increased to `(64 << 20) + MAX_BLOB_CREDENTIAL + 64`.
  - `zero-rs-wire::ClientError` gained `OutcomeUnknown`; `zero-rs-wire::ClientFrame` gained `MessageBatch` and `Attach`.
  - `zero-rs-wire::FrameLimits` gained `max_batch_frame` and `max_batch`; `zero-rs-wire::WireConfig` gained `max_batch_frame`, `max_batch_messages`, `min_rate`, and `capabilities`.
