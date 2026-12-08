# Changelog

## Unreleased

### Behaviour changes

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

### Breaking API changes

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
