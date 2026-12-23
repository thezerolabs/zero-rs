# Public API Inventory and Stability Policy

This document lists every externally visible public item of every published crate in the `zero-rs` workspace and records an explicit stability decision for every public `enum` and every public `struct` with public fields.

Unpublished workspace crates (`zero-rs-bench` and `zero-rs-fuzz`, both marked `publish = false`) and `#[doc(hidden)]` internal items are excluded from the supported public API surface.

## Summary

| Metric | Count |
|---|---:|
| Published crates | 32 |
| Externally visible public items | 3198 |
| Public `enum` types | 397 |
| Public `struct` types with public fields | 655 |
| Decisions — `non_exhaustive` (enums & public-field structs) | 211 |
| Decisions — `private-constructor` (public-field structs) | 6 |
| Decisions — `frozen` (enums & public-field structs) | 835 |
| Opaque / unit structs (no public fields; 1 also `#[non_exhaustive]`) | 457 |

## Stability Rules

Every public `enum` and every public `struct` with one or more public fields carries one of three explicit stability decisions enforced in CI by `scripts/api-check.py` (invoked by `scripts/gate.sh api`):

- **`non_exhaustive`**: The type carries `#[non_exhaustive]` in source. New fields or variants may be added in minor releases without breaking external callers. This is the rule for evolving statistics, report, summary, counter, configuration, and protocol/error types (including `zero-rs-client::ClientError`, `zero-rs-cluster::{BlobDone, BlobOp, Body, Message}`, `zero-rs-core::{LogError, Refusal, RefusalCode, StoreError}`, `zero-rs-engine::{EngineError, ObserverEvent, Outcome}`, `zero-rs-gateway::{Kind, Message, Reply}`, `zero-rs-runtime::{AdminCommand, AdminOutcome, ArchiveFollowerHealth, Health, MembershipError, ObserverStepOutcome, PartitionMigrationError, RuntimeError}`, and `zero-rs-wire::ClientError`).
- **`private-constructor`**: The struct mixes public and private fields and is constructed via constructors or builder methods. External struct literals and exhaustive destructuring are forbidden by the compiler, so new fields can be added safely.
- **`frozen`**: The struct's fields or enum's variants are constructible or exhaustively matchable as written. Used for small fixed value types (`Lsn`, `Position`, `Mark`, `Place`, `BlobRef`, etc.), fixed small enumerations (including closed fixed-format parse/codec error enums whose variants correspond directly to a fixed binary header or finite state set), and configuration/statistics structs that still have external struct-literal or exhaustive-destructuring callers prior to `1.0.0`. `scripts/api-check.py` fails whenever an enum marked `frozen` gains a variant relative to the baseline release: any enum that grows variants must transition to `non_exhaustive`.
- **`opaque` / `unit`**: Structs with no public fields (private-only handles/engines/codecs or zero-sized marker structs); adding private fields never breaks external callers.

### Test-Only and Feature-Gated Items

- `MAX_COUNTED_TENANTS` in `crates/blob/src/file.rs` is private (`const`, not `pub`); external callers configure `BlobConfig::max_counted_tenants` directly.
- Test-, benchmark-, simulator-, and fuzzer-only public helpers are feature-gated: `zero-rs-seal` (`testing`), `zero-rs-store` (`simulator`), `zero-rs-io` (`rdma-stand-in`), `zero-rs-wal` (`fuzzing`), `zero-rs-hcodec` (`conformance`), and `zero-rs-runtime`/`zero-rs-server` (`latency-breakdown`).
- `zero-rs-gateway::testing::{MemConn, Recorder}` remains public as shared test infrastructure for protocol bindings across the workspace and downstream protocol integrations.
- Items marked `#[doc(hidden)]` are internal cross-crate glue and carry no stability guarantee.

### Release Compatibility Gate

`scripts/gate.sh api` runs `python3 -B scripts/api-check.py --self-test` and `python3 -B scripts/api-check.py --check`, which:

1. Extracts every externally visible public item (resolving transitive local `pub use` re-exports), inherent `impl` method, inherent `pub const`, and external re-export of every published crate directly from the Rust source tree (`#[cfg(test)]`, `pub(crate)`, `pub(super)`, and `#[doc(hidden)]` excluded).
2. Verifies 100% coverage and summary counts in this file and checks that every `non_exhaustive` and `private-constructor` decision matches the Rust source.
3. Compares the public API against the checked-in baseline snapshot of the last release, `v0.3.1` (`docs/api-baseline-v0.3.1.json`, cross-verified against git tag `v0.3.1` whenever `.git` and the tag are present), and fails if any breaking change is missing from `## Unreleased`, or from the heading of the version being released, in `CHANGELOG.md`. Each release moves the baseline to itself (D644). Before `1.0.0`, a breaking change is allowed only when listed in `CHANGELOG.md`.

## `zero-rs`

Facade crate (`crates/zero-rs/src/lib.rs`) re-exporting workspace crates and prelude items:

Re-exports: `bytes`, `zr_archive::*`, `zr_auth::*`, `zr_base::*`, `zr_blob::*`, `zr_client::*`, `zr_client::Client`, `zr_cluster::*`, `zr_core::*`, `zr_core::App`, `zr_core::ApplyCtx`, `zr_core::CodecCtx`, `zr_core::CodecError`, `zr_core::DecideCtx`, `zr_core::DecodeOutcome`, `zr_core::IdemKey`, `zr_core::Lsn`, `zr_core::PartitionId`, `zr_core::Position`, `zr_core::Publish`, `zr_core::QueryCtx`, `zr_core::Refusal`, `zr_core::RefusalCode`, `zr_core::SnapshotCtx`, `zr_core::Timestamp`, `zr_engine::*`, `zr_gateway::*`, `zr_h1::*`, `zr_h2::*`, `zr_h3::*`, `zr_http::*`, `zr_io::*`, `zr_jmap::*`, `zr_mqtt::*`, `zr_runtime::*`, `zr_runtime::Behind`, `zr_runtime::Builder`, `zr_runtime::Call`, `zr_runtime::DirStorage`, `zr_runtime::Durability`, `zr_runtime::EngineConfig`, `zr_runtime::EngineStats`, `zr_runtime::Estimate`, `zr_runtime::Expired`, `zr_runtime::ExpiredReason`, `zr_runtime::Handle`, `zr_runtime::Health`, `zr_runtime::Next`, `zr_runtime::Outcome`, `zr_runtime::Page`, `zr_runtime::ReadError`, `zr_runtime::Reader`, `zr_runtime::ReaderSettings`, `zr_runtime::ReaderStats`, `zr_runtime::ReaderView`, `zr_runtime::Runtime`, `zr_runtime::RuntimeConfig`, `zr_runtime::RuntimeError`, `zr_runtime::Storage`, `zr_runtime::Subscription`, `zr_runtime::TimedOut`, `zr_runtime::View`, `zr_seal::*`, `zr_server::*`, `zr_server::Protocol`, `zr_server::Server`, `zr_server::ServerConfig`, `zr_server::TlsSettings`, `zr_sim::*`, `zr_sinks::*`, `zr_smtp::*`, `zr_state::*`, `zr_store::*`, `zr_tenancy::*`, `zr_testkit::*`, `zr_transport::*`, `zr_wal::*`, `zr_web::*`, `zr_wire::*`.

## `zero-rs-archive`

Source root: `crates/archive/src/lib.rs` (91 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ACTIVE_MANIFEST_MAX_SEGMENTS` | const | — | constant |
| `Archive` | struct | opaque | opaque struct (private fields) |
| `ArchiveConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `ArchiveError` | enum | non_exhaustive | `#[non_exhaustive]` enum (11 variants) |
| `ArchiveHead` | struct | frozen | fixed value struct (7 pub fields) |
| `ArchiveHealth` | enum | frozen | fixed enum (3 variants) |
| `ArchiveQuota` | struct | frozen | fixed value struct (2 pub fields) |
| `ArchivedRecord` | struct | frozen | fixed value struct (3 pub fields) |
| `CutPolicy` | struct | frozen | fixed value struct (2 pub fields) |
| `DEFAULT_MAX_SEGMENT_AGE_NS` | const | — | constant |
| `DEFAULT_MAX_SEGMENT_BYTES` | const | — | constant |
| `DEGRADED_PERCENT` | const | — | constant |
| `DamageKind` | enum | non_exhaustive | `#[non_exhaustive]` enum (9 variants) |
| `DamageSpan` | struct | frozen | fixed value struct (4 pub fields) |
| `Digest` | type | — | type alias |
| `DirSecondCopy` | struct | opaque | opaque struct (private fields) |
| `FLAG_LOCAL` | const | — | constant |
| `FLAG_VERIFIED_REMOTE` | const | — | constant |
| `FULL_PERCENT` | const | — | constant |
| `GENESIS_DIGEST` | const | — | constant |
| `GapSpan` | struct | frozen | fixed value struct (3 pub fields) |
| `HeadComparison` | enum | frozen | fixed enum (4 variants) |
| `MANIFEST_FILE` | const | — | constant |
| `MANIFEST_GAP_LEN` | const | — | constant |
| `MANIFEST_HEADER_LEN` | const | — | constant |
| `MANIFEST_MAGIC` | const | — | constant |
| `MANIFEST_PAGE_EXT` | const | — | constant |
| `MANIFEST_PAGE_HEADER_LEN` | const | — | constant |
| `MANIFEST_PAGE_MAGIC` | const | — | constant |
| `MANIFEST_PAGE_MAX_SEGMENTS` | const | — | constant |
| `MANIFEST_PAGE_PREFIX` | const | — | constant |
| `MANIFEST_PAGE_TMP` | const | — | constant |
| `MANIFEST_PAGE_TRAILER_LEN` | const | — | constant |
| `MANIFEST_PAGE_VERSION` | const | — | constant |
| `MANIFEST_SEALED_PREFIX_LEN` | const | — | constant |
| `MANIFEST_SEGMENT_LEN` | const | — | constant |
| `MANIFEST_TMP` | const | — | constant |
| `MANIFEST_TRAILER_LEN` | const | — | constant |
| `MANIFEST_V2_HEADER_LEN` | const | — | constant |
| `MANIFEST_VERSION` | const | — | constant |
| `MANIFEST_VERSION_V2` | const | — | constant |
| `MAX_MANIFEST_BYTES` | const | — | constant |
| `MAX_MANIFEST_GAPS` | const | — | constant |
| `MAX_MANIFEST_PAGE_BYTES` | const | — | constant |
| `MAX_MANIFEST_SEGMENTS` | const | — | constant |
| `MAX_RECORD_BYTES` | const | — | constant |
| `MIN_SEGMENT_LEN` | const | — | constant |
| `Manifest` | struct | frozen | fixed value struct (7 pub fields) |
| `ManifestPage` | struct | frozen | fixed value struct (9 pub fields) |
| `MemSecondCopy` | struct | opaque | opaque struct (private fields) |
| `PART_EXT` | const | — | constant |
| `RECORD_HEADER_LEN` | const | — | constant |
| `RebuildConfig` | struct | frozen | public-field struct |
| `RebuildReport` | struct | non_exhaustive | `#[non_exhaustive]` struct |
| `SEGMENT_EXT` | const | — | constant |
| `SEGMENT_HEADER_LEN` | const | — | constant |
| `SEGMENT_MAGIC` | const | — | constant |
| `SEGMENT_OVERHEAD_LEN` | const | — | constant |
| `SEGMENT_PREFIX` | const | — | constant |
| `SEGMENT_TRAILER_LEN` | const | — | constant |
| `SEGMENT_TRAILER_MAGIC` | const | — | constant |
| `SEGMENT_VERSION` | const | — | constant |
| `STREAM_READ_BUF_LEN` | const | — | constant |
| `SealedPrefix` | struct | frozen | fixed value struct (7 pub fields) |
| `SecondCopy` | trait | — | trait (4 required, 3 default) |
| `SecondCopyKey` | struct | frozen | fixed value struct (3 pub fields) |
| `SegmentHeader` | struct | frozen | fixed value struct (4 pub fields) |
| `SegmentMeta` | struct | frozen | fixed value struct (10 pub fields) |
| `SegmentTrailer` | struct | frozen | fixed value struct (5 pub fields) |
| `VerifiedPageRef` | struct | non_exhaustive | `#[non_exhaustive]` struct (10 pub fields) |
| `VerifiedSegment` | struct | frozen | fixed value struct (3 pub fields) |
| `VerifyReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `compare_heads` | fn | — | function |
| `compute_manifest_page_chain_digest` | fn | — | function |
| `decode_manifest` | fn | — | function |
| `decode_manifest_page` | fn | — | function |
| `decode_segment_header` | fn | — | function |
| `decode_segment_trailer` | fn | — | function |
| `encode_manifest` | fn | — | function |
| `encode_manifest_page` | fn | — | function |
| `encode_record_header` | fn | — | function |
| `encode_segment_header` | fn | — | function |
| `encode_segment_trailer` | fn | — | function |
| `hex_digest` | fn | — | function |
| `manifest_page_file_name` | fn | — | function |
| `parse_manifest_page_file_name` | fn | — | function |
| `part_file_name` | fn | — | function |
| `read_dir_manifest_page` | fn | — | function |
| `read_segment_records_from_bytes` | fn | — | function |
| `read_segment_records_from_file` | fn | — | function |
| `segment_file_name` | fn | — | function |
| `verify_dir_manifest_pages` | fn | — | function |
| `verify_segment_bytes` | fn | — | function |
| `verify_segment_file` | fn | — | function |

## `zero-rs-auth`

Source root: `ext/auth/src/lib.rs` (39 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `Acl` | struct | opaque | opaque struct (private fields) |
| `AclError` | enum | frozen | error enum (5 variants) |
| `AudienceError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `Claims` | struct | opaque | opaque struct (private fields) |
| `ClaimsError` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `DEFAULT_FAILURE_LIMIT` | const | — | constant |
| `DEFAULT_MAX_SOURCES` | const | — | constant |
| `FailureLimit` | struct | frozen | fixed value struct (2 pub fields) |
| `KeyError` | enum | frozen | error enum (5 variants) |
| `Keys` | struct | opaque | opaque struct (private fields) |
| `Kinds` | struct | opaque | opaque struct (private fields) |
| `LeewayError` | enum | non_exhaustive | `#[non_exhaustive]` enum (1 variant) |
| `MAX_AUDIENCES` | const | — | constant |
| `MAX_LEEWAY` | const | — | constant |
| `MAX_REVOKED` | const | — | constant |
| `MAX_SOURCES` | const | — | constant |
| `Names` | enum | frozen | fixed enum (3 variants) |
| `RevokeError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `Rule` | struct | opaque | opaque struct (private fields) |
| `SetKeysError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `TokenAuth` | struct | opaque | opaque struct (private fields) |
| `TokenError` | enum | non_exhaustive | `#[non_exhaustive]` enum (10 variants) |
| `TokenId` | struct | opaque | opaque struct (private fields) |
| `Who` | enum | frozen | fixed enum (3 variants) |
| `acl::MAX_PATTERN_LEN` | const | — | constant |
| `acl::MAX_RULES` | const | — | constant |
| `issue` | fn | — | function |
| `keys::MAX_KEYS` | const | — | constant |
| `keys::MAX_SECRET_LEN` | const | — | constant |
| `keys::MIN_SECRET_LEN` | const | — | constant |
| `token::MAX_AUDIENCE_LEN` | const | — | constant |
| `token::MAX_PRINCIPAL_LEN` | const | — | constant |
| `token::MAX_TENANT_LEN` | const | — | constant |
| `token::MAX_TOKEN_LEN` | const | — | constant |
| `token::MIN_TOKEN_LEN` | const | — | constant |
| `token::TAG_LEN` | const | — | constant |
| `token::TOKEN_ID_LEN` | const | — | constant |
| `token::VERSION` | const | — | constant |
| `verify` | fn | — | function |

## `zero-rs-base`

Source root: `crates/base/src/lib.rs` (42 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AtomicHistogram` | struct | opaque | opaque struct (private fields) |
| `CachePadded` | struct | frozen | newtype/tuple value (1 pub field) |
| `DecryptOutcome` | enum | frozen | fixed enum (2 variants) |
| `DrrConfig` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `DrrPushError` | enum | frozen | error enum (2 variants) |
| `DrrScheduler` | struct | opaque | opaque struct (private fields) |
| `DrrTableFull` | struct | unit | unit struct |
| `Entropy` | trait | — | trait (1 required, 3 default) |
| `EntropyError` | struct | opaque | opaque struct (private fields) |
| `Histogram` | struct | opaque | opaque struct (private fields) |
| `HlcClock` | struct | opaque | opaque struct (private fields) |
| `HlcDriftError` | struct | frozen | fixed value struct (3 pub fields) |
| `HlcTimestamp` | struct | frozen | fixed value struct (3 pub fields) |
| `IdParseError` | struct | unit | unit struct |
| `Latency` | struct | frozen | fixed value struct (5 pub fields) |
| `NamespaceTagged` | type | — | type alias |
| `NoopDecryptor` | struct | unit | unit struct |
| `OsEntropy` | struct | unit | unit struct |
| `PayloadDecryptor` | trait | — | trait (1 required, 1 default) |
| `Rng` | struct | opaque | opaque struct (private fields) |
| `SimRng` | struct | opaque | opaque struct (private fields) |
| `Slab` | struct | opaque | opaque struct (private fields) |
| `SmallBytes` | struct | opaque | opaque struct (private fields) |
| `TaggedCommand` | struct | frozen | fixed value struct (3 pub fields) |
| `WaitCell` | struct | opaque | opaque struct (private fields) |
| `Waiter` | enum | frozen | fixed enum (2 variants) |
| `alloc::Counting` | struct | opaque | opaque struct (private fields) |
| `batch_chain_hash` | fn | — | function |
| `chain::siphash24` | fn | — | function |
| `crc::crc32c_append` | fn | — | function |
| `crc::crc32c_portable` | fn | — | function |
| `crc32c` | fn | — | function |
| `mpsc::Receiver` | struct | opaque | opaque struct (private fields) |
| `mpsc::Sender` | struct | opaque | opaque struct (private fields) |
| `mpsc::channel` | fn | — | function |
| `slab::Key` | type | — | type alias |
| `slab::slot` | fn | — | function |
| `spsc::Consumer` | struct | opaque | opaque struct (private fields) |
| `spsc::Producer` | struct | opaque | opaque struct (private fields) |
| `spsc::channel` | fn | — | function |
| `tagged_channel` | fn | — | function |
| `wipe::Wiped` | struct | opaque | opaque struct (private fields) |

## `zero-rs-blob`

Source root: `crates/blob/src/lib.rs` (29 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BlobCacheEvictor` | trait | — | trait (2 required, 0 default) |
| `BlobCacheStats` | struct | frozen | stats/report struct (10 pub fields); read via field access |
| `BlobConfig` | struct | frozen | config/options struct (12 pub fields); construct via `Default`/`new` |
| `BlobEvictionReport` | struct | frozen | stats/report struct (3 pub fields); read via field access |
| `BlobFinding` | struct | frozen | fixed value struct (3 pub fields) |
| `BlobRef` | struct | frozen | fixed value struct (5 pub fields) |
| `BlobReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `BlobScope` | enum | frozen | fixed enum (2 variants) |
| `BlobSecret` | struct | opaque | opaque struct (private fields) |
| `BlobWatermarkError` | enum | frozen | error enum (3 variants) |
| `BlobWatermarkPolicy` | struct | frozen | fixed value struct (4 pub fields) |
| `ContentAddressedBlobStore` | struct | opaque | opaque struct (private fields) |
| `DEFAULT_BLOB_EVICT_TARGET_PCT` | const | — | constant |
| `DEFAULT_BLOB_SHED_PCT` | const | — | constant |
| `DEFAULT_BLOB_WARN_PCT` | const | — | constant |
| `EvictableBlobCache` | struct | opaque | opaque struct (private fields) |
| `FileBlobStore` | struct | opaque | opaque struct (private fields) |
| `MAX_BLOB_BYTES` | const | — | constant |
| `MIN_SECRET_BYTES` | const | — | constant |
| `MemBlobStore` | struct | opaque | opaque struct (private fields) |
| `MemOffWalBlobStore` | struct | opaque | opaque struct (private fields) |
| `OFF_WAL_BLOB_HEADER_LEN` | const | — | constant |
| `OffWalBlobError` | enum | frozen | error enum (10 variants) |
| `OffWalBlobReader` | struct | opaque | opaque struct (private fields) |
| `OffWalBlobSink` | trait | — | trait (1 required, 1 default) |
| `OffWalBlobSource` | trait | — | trait (2 required, 2 default) |
| `StreamSha256` | struct | opaque | opaque struct (private fields) |
| `WatermarkedBlobStore` | struct | opaque | opaque struct (private fields) |
| `on_disk_blob_bytes` | fn | — | function |
| `verify_blobs` | fn | — | function |

## `zero-rs-client`

Source root: `crates/client/src/lib.rs` (28 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AffineClient` | struct | opaque | opaque struct (private fields) |
| `AffinePipeline` | struct | opaque | opaque struct (private fields) |
| `BatchCmd` | struct | frozen | fixed value struct (4 pub fields) |
| `Client` | struct | opaque | opaque struct (private fields) |
| `ClientError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (10 variants) |
| `ClientEvent` | enum | frozen | fixed enum (1 variant) |
| `DEFAULT_ATTACH_BACKOFF` | const | — | constant |
| `DEFAULT_CONNECT_TIMEOUT` | const | — | constant |
| `DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES` | const | — | constant |
| `DEFAULT_EXCEPTION_CACHE_TTL` | const | — | constant |
| `DEFAULT_KEEPALIVE` | const | — | constant |
| `DEFAULT_MAX_QUEUED` | const | — | constant |
| `DEFAULT_MAX_QUEUED_BYTES` | const | — | constant |
| `DEFAULT_MAX_READ_AHEAD` | const | — | constant |
| `DEFAULT_PONG_WAIT` | const | — | constant |
| `GroupClient` | struct | opaque | opaque struct (private fields) |
| `HELLO_WAIT` | const | — | constant |
| `MAX_ATTACH_BACKOFF` | const | — | constant |
| `OutboundExt` | trait | — | trait (2 required, 0 default) |
| `Pipeline` | struct | opaque | opaque struct (private fields) |
| `PromisedReply` | struct | frozen | fixed value struct (2 pub fields) |
| `TlsSessionCache` | struct | opaque | opaque struct (private fields) |
| `ctl::NO_NODE` | const | — | constant |
| `ctl::NodeInfo` | struct | frozen | fixed value struct (3 pub fields) |
| `ctl::NodePartition` | struct | frozen | fixed value struct (2 pub fields) |
| `ctl::parse_node_info` | fn | — | function |
| `ctl::run` | fn | — | function |
| `ctl::verify_node_number` | fn | — | function |

## `zero-rs-cluster`

Source root: `crates/cluster/src/lib.rs` (149 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AREA_FLAG_HEALING` | const | — | constant |
| `AREA_FLAG_MARK` | const | — | constant |
| `AddressUse` | enum | frozen | fixed enum (3 variants) |
| `AreaMark` | enum | frozen | fixed enum (3 variants) |
| `BatchState` | struct | frozen | fixed value struct (4 pub fields) |
| `BlobBody` | enum | frozen | fixed enum (9 variants) |
| `BlobConfig` | struct | frozen | config/options struct (19 pub fields); construct via `Default`/`new` |
| `BlobCopier` | struct | opaque | opaque struct (private fields) |
| `BlobCounters` | struct | frozen | stats/report struct (18 pub fields); read via field access |
| `BlobDone` | enum | non_exhaustive | `#[non_exhaustive]` enum (10 variants) |
| `BlobMembers` | struct | opaque | opaque struct (private fields) |
| `BlobMessage` | struct | frozen | fixed value struct (8 pub fields) |
| `BlobName` | struct | frozen | fixed value struct (2 pub fields) |
| `BlobOp` | enum | non_exhaustive | `#[non_exhaustive]` enum (8 variants) |
| `BlobOpId` | struct | frozen | newtype/tuple value (1 pub field) |
| `BlobOutput` | enum | frozen | fixed enum (13 variants) |
| `BlobRead` | struct | frozen | fixed value struct (2 pub fields) |
| `BlobStart` | enum | frozen | fixed enum (2 variants) |
| `BlobStat` | struct | frozen | fixed value struct (2 pub fields) |
| `BlobWholeQuestion` | struct | frozen | fixed value struct (5 pub fields) |
| `Body` | enum | non_exhaustive | `#[non_exhaustive]` enum (23 variants) |
| `Boot` | struct | frozen | fixed value struct (4 pub fields) |
| `BootError` | struct | frozen | newtype/tuple value (1 pub field) |
| `Bounded` | struct | opaque | opaque struct (private fields) |
| `ChangeAccepted` | enum | frozen | fixed enum (2 variants) |
| `ChangeError` | enum | frozen | error enum (19 variants) |
| `ChangeKind` | enum | frozen | fixed enum (4 variants) |
| `ClusterWriteFence` | struct | opaque | opaque struct (private fields) |
| `Config` | struct | non_exhaustive | `#[non_exhaustive]` struct (36 pub fields) |
| `Counters` | struct | non_exhaustive | `#[non_exhaustive]` struct (40 pub fields) |
| `DEFAULT_CHANGE_HOLD` | const | — | constant |
| `DEFAULT_DELTA_BATCH_RECORDS` | const | — | constant |
| `DEFAULT_DELTA_DEDUP_CAPACITY` | const | — | constant |
| `DEFAULT_DELTA_MAX_CLOCK_DRIFT_US` | const | — | constant |
| `DEFAULT_DELTA_MAX_IN_FLIGHT` | const | — | constant |
| `DEFAULT_DELTA_MAX_ORIGINS` | const | — | constant |
| `DEFAULT_DELTA_MAX_PEERS` | const | — | constant |
| `DEFAULT_DELTA_MAX_PEER_CURSORS` | const | — | constant |
| `DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL` | const | — | constant |
| `DEFAULT_DELTA_MAX_REORDER` | const | — | constant |
| `DEFAULT_DELTA_RETRY_INTERVAL_US` | const | — | constant |
| `DEFAULT_ERASE_DEADLINE` | const | — | constant |
| `DEFAULT_FROZEN_RETRY_AFTER_MS` | const | — | constant |
| `DEFAULT_INCARNATION_AUTO_WINDOW_MS` | const | — | constant |
| `DEFAULT_MAX_UNSYNCED_AGE` | const | — | constant |
| `DEFAULT_MAX_UNSYNCED_BYTES` | const | — | constant |
| `DEFAULT_MEMORY_CLEAN_AFTER` | const | — | constant |
| `DELTA_SYNC_MSG_MAGIC` | const | — | constant |
| `DecodeError` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `DeltaSyncCodecError` | enum | frozen | error enum (7 variants) |
| `DeltaSyncConfig` | struct | frozen | config/options struct (14 pub fields); construct via `Default`/`new` |
| `DeltaSyncMsg` | enum | frozen | fixed enum (5 variants) |
| `DeltaSyncOutput` | enum | frozen | fixed enum (4 variants) |
| `DeltaSyncPeer` | struct | opaque | opaque struct (private fields) |
| `DeltaSyncSession` | struct | opaque | opaque struct (private fields) |
| `DeltaSyncStats` | struct | frozen | stats/report struct (20 pub fields); read via field access |
| `DestroyReason` | enum | frozen | fixed enum (2 variants) |
| `DiskDone` | enum | frozen | fixed enum (5 variants) |
| `DiskOp` | enum | frozen | fixed enum (12 variants) |
| `ENTRY_BODY_MAX` | const | — | constant |
| `EncodeError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `EntryBody` | struct | frozen | fixed value struct (4 pub fields) |
| `ErasureAction` | enum | frozen | fixed enum (2 variants) |
| `ErasureEntry` | struct | frozen | fixed value struct (3 pub fields) |
| `ErasureGate` | struct | opaque | opaque struct (private fields) |
| `ErasureGateError` | enum | frozen | error enum (3 variants) |
| `ErasurePhase` | enum | frozen | fixed enum (3 variants) |
| `Feed` | struct | opaque | opaque struct (private fields) |
| `FenceEpochError` | enum | frozen | error enum (1 variant) |
| `FencedReadOnly` | struct | frozen | fixed value struct (1 pub field) |
| `Found` | struct | frozen | fixed value struct (4 pub fields) |
| `FoundIncarnation` | struct | frozen | fixed value struct (2 pub fields) |
| `GROUP_AREA_ENCODED_MAX` | const | — | constant |
| `GROUP_AREA_HEADER_BYTES` | const | — | constant |
| `GROUP_AREA_VERSION` | const | — | constant |
| `GROUP_RECORD_WIRE_MAX` | const | — | constant |
| `GroupArea` | struct | frozen | fixed value struct (5 pub fields) |
| `GroupRecord` | struct | frozen | fixed value struct (5 pub fields) |
| `HealingMark` | struct | frozen | fixed value struct (2 pub fields) |
| `IncarnationCause` | enum | frozen | fixed enum (2 variants) |
| `IncarnationChange` | struct | frozen | fixed value struct (7 pub fields) |
| `JoinDecision` | enum | frozen | fixed enum (3 variants) |
| `JoinError` | enum | frozen | error enum (6 variants) |
| `LAST_VIEW` | const | — | constant |
| `MAX_ADDRESS_LEN` | const | — | constant |
| `MAX_AREA_ADDRESSES` | const | — | constant |
| `MAX_BODY_ADDRESSES` | const | — | constant |
| `MAX_CHANGE_HOLD` | const | — | constant |
| `MAX_REPLICAS` | const | — | constant |
| `MIN_ELECTION_HEARTBEAT_RATIO` | const | — | constant |
| `MarkedHeader` | struct | frozen | fixed value struct (2 pub fields) |
| `Member` | struct | frozen | fixed value struct (3 pub fields) |
| `MemberAddress` | struct | frozen | fixed value struct (2 pub fields) |
| `MemberChange` | enum | frozen | fixed enum (4 variants) |
| `MemberRole` | enum | frozen | fixed enum (3 variants) |
| `Members` | struct | opaque | opaque struct (private fields) |
| `MembersInfo` | struct | frozen | fixed value struct (11 pub fields) |
| `MemoryAcks` | enum | frozen | fixed enum (2 variants) |
| `MemoryQuorum` | enum | frozen | fixed enum (2 variants) |
| `MemoryStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (16 pub fields) |
| `Message` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `MovedOrFrozen` | struct | frozen | fixed value struct (3 pub fields) |
| `NO_NODE` | const | — | constant |
| `NamespaceFenceError` | enum | frozen | error enum (3 variants) |
| `NamespaceFenceTable` | struct | opaque | opaque struct (private fields) |
| `NamespaceLifecycleState` | enum | frozen | fixed enum (3 variants) |
| `NotConverging` | struct | frozen | fixed value struct (4 pub fields) |
| `OnLoss` | enum | frozen | fixed enum (2 variants) |
| `OpenEntryInfo` | struct | frozen | fixed value struct (10 pub fields) |
| `OpenReader` | type | — | type alias |
| `Output` | enum | frozen | fixed enum (11 variants) |
| `PEER_WIRE_CAPS_LEN` | const | — | constant |
| `PeerWireCaps` | struct | frozen | fixed value struct (3 pub fields) |
| `PendingChangeInfo` | struct | frozen | fixed value struct (8 pub fields) |
| `QueryMode` | enum | frozen | fixed enum (2 variants) |
| `ReadOnlyFence` | struct | opaque | opaque struct (private fields) |
| `ReadOnlyFenceStats` | struct | frozen | stats/report struct (3 pub fields); read via field access |
| `ReadPoint` | struct | opaque | opaque struct (private fields) |
| `Replica` | struct | opaque | opaque struct (private fields) |
| `ReplicaEvent` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `ReplicatedLog` | struct | opaque | opaque struct (private fields) |
| `Role` | enum | frozen | fixed enum (5 variants) |
| `RollingUpgradeState` | struct | opaque | opaque struct (private fields) |
| `SnapDone` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `SnapId` | struct | frozen | public-field struct |
| `SnapInstallOutcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `SnapOp` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `SnapWriteOutcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `StorePosition` | struct | frozen | fixed value struct (6 pub fields) |
| `SuperblockUpgradeAction` | struct | frozen | fixed value struct (2 pub fields) |
| `TransferError` | enum | frozen | error enum (5 variants) |
| `TransferStatus` | enum | frozen | fixed enum (2 variants) |
| `UpgradePhase` | enum | frozen | fixed enum (3 variants) |
| `Versions` | struct | opaque | opaque struct (private fields) |
| `WireVersionRefusal` | enum | frozen | fixed enum (3 variants) |
| `WriteFenceRefusal` | enum | frozen | fixed enum (2 variants) |
| `WritePath` | enum | frozen | fixed enum (3 variants) |
| `check_join` | fn | — | function |
| `compute_first_view` | fn | — | function |
| `draw_stint` | fn | — | function |
| `encode_group_entry_batch` | fn | — | function |
| `encode_incarnation_entry_batch` | fn | — | function |
| `encode_marked_batch` | fn | — | function |
| `header_hash` | fn | — | function |
| `negotiate_delta_wire_version` | fn | — | function |
| `parse_incarnation_batch_body` | fn | — | function |
| `parse_marked_batch_body` | fn | — | function |
| `plan_drain_transfers` | fn | — | function |
| `plan_leader_transfers` | fn | — | function |
| `quorum` | fn | — | function |
| `recovery_quorum` | fn | — | function |
| `replicated` | fn | — | function |
| `retired_blob_notice` | fn | — | function |
| `retired_notice` | fn | — | function |
| `valid_address` | fn | — | function |

## `zero-rs-core`

Source root: `crates/core/src/lib.rs` (181 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `Admit` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `App` | trait | — | trait (8 required, 21 default) |
| `ApplyCtx` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `BlobPin` | enum | frozen | fixed enum (3 variants) |
| `BlobRef` | struct | frozen | fixed value struct (2 pub fields) |
| `BlobStat` | struct | frozen | fixed value struct (2 pub fields) |
| `BlobStore` | trait | — | trait (6 required, 33 default) |
| `BlobWriteId` | struct | frozen | newtype/tuple value (1 pub field) |
| `CodecCtx` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `CodecError` | struct | frozen | newtype/tuple value (1 pub field) |
| `Committed` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `DecideCtx` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `DecodeOutcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `EraseKeyStore` | trait | — | trait (2 required, 1 default) |
| `FILTER_BITS_DEFAULT` | const | — | constant |
| `FILTER_BITS_MAX` | const | — | constant |
| `Fact` | struct | opaque | opaque struct (private fields) |
| `Follow` | struct | opaque | opaque struct (private fields) |
| `Hooks` | trait | — | trait (0 required, 2 default) |
| `IdemDeriver` | struct | opaque | opaque struct (private fields) |
| `IdemDomain` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `IdemKey` | struct | frozen | newtype/tuple value (1 pub field) |
| `Incarnation` | struct | frozen | newtype/tuple value (1 pub field) |
| `KERNEL_TABLES` | const | — | constant |
| `KeyDestroyReason` | enum | frozen | fixed enum (2 variants) |
| `KeyRange` | struct | opaque | opaque struct (private fields) |
| `Log` | trait | — | trait (7 required, 17 default) |
| `LogAnchor` | struct | frozen | fixed value struct (3 pub fields) |
| `LogError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (6 variants) |
| `LogHalt` | struct | opaque | opaque struct (private fields) |
| `LogReader` | trait | — | trait (3 required, 4 default) |
| `LogReaderFactory` | type | — | type alias |
| `Lsn` | struct | frozen | newtype/tuple value (1 pub field) |
| `Mark` | struct | frozen | fixed value struct (2 pub fields) |
| `Nanos` | type | — | type alias |
| `Next` | enum | frozen | fixed enum (2 variants) |
| `NodeId` | type | — | type alias |
| `NotLoaded` | struct | unit | unit struct |
| `OpenCut` | struct | opaque | opaque struct (private fields) |
| `OpenDamage` | struct | opaque | opaque struct (private fields) |
| `PartitionId` | type | — | type alias |
| `PartitionRule` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `Partitioner` | struct | opaque | opaque struct (private fields) |
| `Place` | struct | opaque | opaque struct (private fields) |
| `PlacementKeyError` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `Position` | struct | frozen | fixed value struct (2 pub fields) |
| `Projection` | trait | — | trait (2 required, 1 default) |
| `Promise` | enum | frozen | fixed enum (2 variants) |
| `Publish` | struct | non_exhaustive | `#[non_exhaustive]` opaque struct |
| `PublishBuf` | struct | opaque | opaque struct (private fields) |
| `PublishIter` | struct | opaque | opaque struct (private fields) |
| `PublishWriter` | struct | opaque | opaque struct (private fields) |
| `QueryCtx` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `ReadSet` | struct | opaque | opaque struct (private fields) |
| `Records` | struct | opaque | opaque struct (private fields) |
| `Refusal` | struct | non_exhaustive | `#[non_exhaustive]` struct (8 pub fields) |
| `RefusalCode` | enum | non_exhaustive | `#[non_exhaustive]` enum (19 variants) |
| `RefusalRoute` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `RefusalRow` | struct | frozen | fixed value struct (6 pub fields) |
| `Release` | struct | frozen | fixed value struct (2 pub fields) |
| `RoutingHash` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `RoutingSeed` | struct | opaque | opaque struct (private fields) |
| `Run` | struct | frozen | fixed value struct (4 pub fields) |
| `RunKind` | enum | frozen | fixed enum (4 variants) |
| `Scrub` | trait | — | trait (1 required, 0 default) |
| `ScrubDamage` | struct | frozen | fixed value struct (5 pub fields) |
| `ScrubStep` | struct | frozen | fixed value struct (4 pub fields) |
| `Sink` | trait | — | trait (3 required, 1 default) |
| `SinkError` | struct | frozen | newtype/tuple value (1 pub field) |
| `SinkEvent` | enum | non_exhaustive | `#[non_exhaustive]` enum (1 variant) |
| `SinkMode` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `SnapshotCtx` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `SnapshotStore` | trait | — | trait (2 required, 2 default) |
| `StateRead` | trait | — | trait (4 required, 0 default) |
| `StateWrite` | trait | — | trait (6 required, 0 default) |
| `StoreError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (6 variants) |
| `Submitted` | enum | frozen | fixed enum (2 variants) |
| `SubscriptionEnd` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `TableId` | struct | frozen | newtype/tuple value (1 pub field) |
| `TableKind` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `TableSpec` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `TenantUse` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `Timer` | struct | non_exhaustive | `#[non_exhaustive]` struct (4 pub fields) |
| `TimerChange` | enum | frozen | fixed enum (2 variants) |
| `TimerOps` | trait | — | trait (2 required, 0 default) |
| `TimerPlan` | struct | opaque | opaque struct (private fields) |
| `Timestamp` | struct | frozen | newtype/tuple value (1 pub field) |
| `ViewBatch` | struct | frozen | fixed value struct (2 pub fields) |
| `ViewRead` | trait | — | trait (1 required, 0 default) |
| `ViewReader` | trait | — | trait (3 required, 0 default) |
| `ViewStore` | trait | — | trait (4 required, 16 default) |
| `hash64` | fn | — | function |
| `limits::COUNTER_LANES` | const | — | constant |
| `limits::FACT_NAMED` | const | — | constant |
| `limits::KEY_BYTES` | const | — | constant |
| `limits::RANGE_RECORDS` | const | — | constant |
| `limits::RECORD_BYTES` | const | — | constant |
| `limits::RECORD_ENTRIES` | const | — | constant |
| `limits::RECORD_NAMED` | const | — | constant |
| `limits::RECORD_RANGE_DELETIONS` | const | — | constant |
| `limits::VALUE_BYTES` | const | — | constant |
| `mark::MAX_MARK_TAIL_LEN` | const | — | constant |
| `mark::decode_mark_tail` | fn | — | function |
| `mark::decode_run` | fn | — | function |
| `mark::encode_mark_tail` | fn | — | function |
| `mark::encode_run` | fn | — | function |
| `partition_of` | fn | — | function |
| `placement::ANSWER_FACTOR` | const | — | constant |
| `placement::Address` | struct | opaque | opaque struct (private fields) |
| `placement::BUCKETS` | const | — | constant |
| `placement::Change` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `placement::Digest` | struct | opaque | opaque struct (private fields) |
| `placement::DrainPlanError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `placement::Entries` | struct | opaque | opaque struct (private fields) |
| `placement::Entry` | struct | opaque | opaque struct (private fields) |
| `placement::JoinAnswer` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `placement::Leaders` | struct | opaque | opaque struct (private fields) |
| `placement::Learner` | struct | opaque | opaque struct (private fields) |
| `placement::Lists` | struct | opaque | opaque struct (private fields) |
| `placement::MAX_ADDRESS` | const | — | constant |
| `placement::MAX_ADDRESSES` | const | — | constant |
| `placement::MAX_ENTRY` | const | — | constant |
| `placement::MAX_HOPS` | const | — | constant |
| `placement::MAX_MEMBERS` | const | — | constant |
| `placement::MAX_PARTITIONS` | const | — | constant |
| `placement::MIN_DIGEST` | const | — | constant |
| `placement::Marks` | struct | opaque | opaque struct (private fields) |
| `placement::Member` | struct | opaque | opaque struct (private fields) |
| `placement::MemberState` | struct | non_exhaustive | `#[non_exhaustive]` struct (12 pub fields) |
| `placement::Merged` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `placement::Move` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `placement::MoveStep` | struct | opaque | opaque struct (private fields) |
| `placement::NodeEntry` | struct | opaque | opaque struct (private fields) |
| `placement::NodeSlot` | struct | opaque | opaque struct (private fields) |
| `placement::PlacementError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `placement::Plan` | struct | opaque | opaque struct (private fields) |
| `placement::PlanStop` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `placement::RANGE` | const | — | constant |
| `placement::Route` | struct | opaque | opaque struct (private fields) |
| `placement::Routes` | struct | opaque | opaque struct (private fields) |
| `placement::Slot` | struct | opaque | opaque struct (private fields) |
| `placement::Source` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `placement::Step` | enum | non_exhaustive | `#[non_exhaustive]` enum (12 variants) |
| `placement::Stop` | enum | non_exhaustive | `#[non_exhaustive]` enum (9 variants) |
| `placement::Table` | struct | opaque | opaque struct (private fields) |
| `placement::Target` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `placement::USE_ADMIN` | const | — | constant |
| `placement::USE_CLIENT` | const | — | constant |
| `placement::USE_PEER` | const | — | constant |
| `placement::Wait` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `placement::answer_limit` | fn | — | function |
| `placement::digest_len` | fn | — | function |
| `placement::fnv1a64` | fn | — | function |
| `placement::join` | fn | — | function |
| `placement::plan` | fn | — | function |
| `placement::plan_drain_transfers` | fn | — | function |
| `placement::plan_leader_transfers` | fn | — | function |
| `placement::preferred_leaders` | fn | — | function |
| `placement::ring` | fn | — | function |
| `record::GROUP_BODY_MAX` | const | — | constant |
| `record::GROUP_RECORD_MAX` | const | — | constant |
| `record::INCARNATION_BODY_LEN` | const | — | constant |
| `record::INCARNATION_RECORD_LEN` | const | — | constant |
| `record::IncarnationBody` | struct | frozen | fixed value struct (4 pub fields) |
| `record::READ_ONLY_FENCE_KEY_LEN` | const | — | constant |
| `record::RECORD_FLAG_INCARNATION` | const | — | constant |
| `record::RECORD_FLAG_SYSTEM` | const | — | constant |
| `record::RecordView` | struct | private-constructor | constructor-built (9 pub fields, 2 private fields) |
| `record::RecordWriter` | struct | opaque | opaque struct (private fields) |
| `record::SYSTEM_BODY_MAX` | const | — | constant |
| `record::SYSTEM_KEY_MAX` | const | — | constant |
| `record::SYSTEM_KIND_READ_ONLY_FENCE` | const | — | constant |
| `record::SYSTEM_RECORD_MAX` | const | — | constant |
| `record::SystemBody` | struct | opaque | opaque struct (private fields) |
| `record::VarRefusal` | enum | frozen | fixed enum (3 variants) |
| `record::decode_read_only_fence_key` | fn | — | function |
| `record::encode_read_only_fence_key` | fn | — | function |
| `record::get_var` | fn | — | function |
| `record::put_group_record` | fn | — | function |
| `record::put_incarnation_record` | fn | — | function |
| `record::put_system_record` | fn | — | function |
| `record::put_var` | fn | — | function |
| `record::read_var` | fn | — | function |
| `route_partition` | fn | — | function |
| `siphash13` | fn | — | function |
| `siphash24_128` | fn | — | function |

## `zero-rs-engine`

Source root: `crates/engine/src/lib.rs` (69 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BlobPinFollower` | struct | opaque | opaque struct (private fields) |
| `BlobPins` | struct | opaque | opaque struct (private fields) |
| `BoundedObserverTap` | struct | opaque | opaque struct (private fields) |
| `CATCH_UP_BATCH` | const | — | constant |
| `Caller` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `CatchUp` | struct | opaque | opaque struct (private fields) |
| `CatchUpBatch` | struct | frozen | fixed value struct (4 pub fields) |
| `CatchUpError` | enum | frozen | error enum (6 variants) |
| `CatchUpFollower` | struct | opaque | opaque struct (private fields) |
| `CaughtUp` | enum | frozen | fixed enum (5 variants) |
| `CausalCommand` | struct | frozen | fixed value struct (2 pub fields) |
| `CommandMeta` | struct | frozen | fixed value struct (1 pub field) |
| `CommittedDelta` | struct | frozen | fixed value struct (9 pub fields) |
| `Core` | struct | opaque | opaque struct (private fields) |
| `DEFAULT_SPILL_THRESHOLD_BYTES` | const | — | constant |
| `Delivery` | enum | frozen | fixed enum (3 variants) |
| `Durability` | enum | frozen | fixed enum (2 variants) |
| `Engine` | struct | opaque | opaque struct (private fields) |
| `EngineConfig` | struct | frozen | config/options struct (33 pub fields); construct via `Default`/`new` |
| `EngineError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (8 variants) |
| `EngineStats` | struct | frozen | stats/report struct (40 pub fields); read via field access |
| `EngineTtlIdem` | struct | opaque | opaque struct (private fields) |
| `Follower` | trait | — | trait (3 required, 13 default) |
| `LineRun` | struct | frozen | fixed value struct (4 pub fields) |
| `MAX_FLOOR_MEMO` | const | — | constant |
| `MAX_PASSES` | const | — | constant |
| `Member` | struct | opaque | opaque struct (private fields) |
| `MemberStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `MissingBlob` | struct | frozen | fixed value struct (3 pub fields) |
| `ObserverCatchUp` | trait | — | trait (2 required, 3 default) |
| `ObserverEvent` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `ObserverReceiver` | struct | opaque | opaque struct (private fields) |
| `ObserverSender` | struct | opaque | opaque struct (private fields) |
| `ObserverTapStats` | struct | frozen | stats/report struct (9 pub fields); read via field access |
| `Outcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (13 variants) |
| `PENDING_ERASURES_FILE` | const | — | constant |
| `POISONED` | const | — | constant |
| `PendingErasures` | struct | opaque | opaque struct (private fields) |
| `RECENT_MISSING` | const | — | constant |
| `Replica` | struct | opaque | opaque struct (private fields) |
| `RunHistory` | struct | frozen | fixed value struct (6 pub fields) |
| `SPLICE_MAX` | const | — | constant |
| `SYSTEM_ENTRIES_MAX` | const | — | constant |
| `SharedBlobStore` | type | — | type alias |
| `SharedView` | struct | opaque | opaque struct (private fields) |
| `SinkFollower` | struct | opaque | opaque struct (private fields) |
| `SinkLead` | struct | opaque | opaque struct (private fields) |
| `StateCatchUpReader` | struct | opaque | opaque struct (private fields) |
| `SystemApplied` | struct | frozen | fixed value struct (4 pub fields) |
| `SystemTable` | struct | opaque | opaque struct (private fields) |
| `ViewFollower` | struct | opaque | opaque struct (private fields) |
| `WalObserver` | trait | — | trait (1 required, 1 default) |
| `WantOutcome` | enum | frozen | fixed enum (3 variants) |
| `Wanted` | struct | opaque | opaque struct (private fields) |
| `catch_up_all` | fn | — | function |
| `erasure::PENDING_ERASURES_STAGED` | const | — | constant |
| `erasure::PENDING_ERASURES_TMP` | const | — | constant |
| `erasure::PENDING_FORMAT_VERSION` | const | — | constant |
| `erasure::PENDING_HEADER_LEN` | const | — | constant |
| `erasure::PENDING_HEADER_MAGIC` | const | — | constant |
| `erasure::PENDING_MIN_FILE_LEN` | const | — | constant |
| `erasure::PENDING_TRAILER_LEN` | const | — | constant |
| `erasure::PENDING_TRAILER_MAGIC` | const | — | constant |
| `observer_channel` | fn | — | function |
| `timestamp_to_ms` | fn | — | function |
| `validate_pending_erasures_file` | fn | — | function |
| `view_checkpoint` | fn | — | function |
| `view_get` | fn | — | function |
| `view_scan` | fn | — | function |

## `zero-rs-gateway`

Source root: `crates/gateway/src/lib.rs` (87 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `After` | enum | frozen | fixed enum (2 variants) |
| `BLOB_LOAD` | const | — | constant |
| `BLOB_STORE` | const | — | constant |
| `Backend` | trait | — | trait (6 required, 5 default) |
| `Budget` | struct | opaque | opaque struct (private fields) |
| `Carrier` | trait | — | trait (4 required, 3 default) |
| `ChangeRefusal` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `Changed` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `Charge` | struct | opaque | opaque struct (private fields) |
| `Check` | trait | — | trait (2 required, 9 default) |
| `CheckCtx` | struct | frozen | fixed value struct (3 pub fields) |
| `Checks` | struct | opaque | opaque struct (private fields) |
| `CloseReason` | enum | frozen | fixed enum (4 variants) |
| `ConnEvent` | enum | frozen | fixed enum (7 variants) |
| `ConnGate` | struct | opaque | opaque struct (private fields) |
| `ConnInfo` | struct | frozen | fixed value struct (8 pub fields) |
| `ConnState` | struct | opaque | opaque struct (private fields) |
| `Connection` | trait | — | trait (11 required, 3 default) |
| `Dispatch` | trait | — | trait (7 required, 10 default) |
| `Ends` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `Freshness` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `Gateway` | struct | opaque | opaque struct (private fields) |
| `GatewayStats` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `Grant` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `Hold` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `IdemInput` | struct | frozen | fixed value struct (2 pub fields) |
| `Judged` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `Kind` | enum | non_exhaustive | `#[non_exhaustive]` enum (7 variants) |
| `Limits` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `Lineup` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `MAX_KEY_PREFIX` | const | — | constant |
| `Message` | struct | non_exhaustive | `#[non_exhaustive]` struct (15 pub fields) |
| `Outbound` | struct | frozen | fixed value struct (3 pub fields) |
| `Pace` | struct | opaque | opaque struct (private fields) |
| `Read` | enum | frozen | fixed enum (3 variants) |
| `Refused` | struct | frozen | fixed value struct (3 pub fields) |
| `Reply` | enum | non_exhaustive | `#[non_exhaustive]` enum (15 variants) |
| `RequestId` | type | — | type alias |
| `RetireKey` | struct | non_exhaustive | `#[non_exhaustive]` struct (1 pub field) |
| `Revocation` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `Revoke` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `SharedCredential` | struct | opaque | opaque struct (private fields) |
| `Slot` | enum | frozen | fixed enum (5 variants) |
| `StreamError` | enum | frozen | error enum (7 variants) |
| `StreamId` | struct | frozen | newtype/tuple value (1 pub field) |
| `StreamKind` | enum | frozen | fixed enum (2 variants) |
| `Taken` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `Transport` | enum | frozen | fixed enum (4 variants) |
| `Unrevoke` | struct | non_exhaustive | `#[non_exhaustive]` struct (1 pub field) |
| `Verdict` | enum | frozen | fixed enum (2 variants) |
| `VerifiedName` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `carrier::ATTACHED_MAX_BATCH` | const | — | constant |
| `carrier::ATTACHED_MAX_BATCH_FRAME` | const | — | constant |
| `carrier::ATTACHED_MAX_FRAME` | const | — | constant |
| `carrier::AttachedLimits` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `codec::MAX_NOT_LEADER_ADDRESS` | const | — | constant |
| `codec::MAX_NOT_LEADER_MEMBERS` | const | — | constant |
| `codec::NOT_LEADER_FIELD_ADDRESS` | const | — | constant |
| `codec::NOT_LEADER_FIELD_COUNT` | const | — | constant |
| `codec::NOT_LEADER_FIELD_EPOCH` | const | — | constant |
| `codec::NOT_LEADER_FIELD_MEMBER` | const | — | constant |
| `codec::NOT_LEADER_FIELD_OWN` | const | — | constant |
| `codec::NOT_LEADER_FIELD_PARTITION` | const | — | constant |
| `codec::NOT_LEADER_FIELD_VIEW` | const | — | constant |
| `codec::NotLeaderForm` | enum | frozen | fixed enum (3 variants) |
| `codec::check_promised` | fn | — | function |
| `codec::decode_message` | fn | — | function |
| `codec::decode_message_promised` | fn | — | function |
| `codec::decode_outbound` | fn | — | function |
| `codec::decode_outbound_fields` | fn | — | function |
| `codec::decode_outbound_hint_only` | fn | — | function |
| `codec::encode_message` | fn | — | function |
| `codec::encode_message_promised` | fn | — | function |
| `codec::encode_outbound` | fn | — | function |
| `codec::encode_outbound_hint_only` | fn | — | function |
| `codec::encode_promised` | fn | — | function |
| `codec::encode_promised_hint_only` | fn | — | function |
| `codec::for_older_client` | fn | — | function |
| `codec::max_message_len` | fn | — | function |
| `codec::refusable_request` | fn | — | function |
| `codec::refusable_request_promised` | fn | — | function |
| `codec::unknown_outbound` | fn | — | function |
| `codec::without_marks` | fn | — | function |
| `codec::without_moved` | fn | — | function |
| `message::Promised` | struct | frozen | fixed value struct (2 pub fields) |
| `testing::MemConn` | struct | opaque | opaque struct (private fields) |
| `testing::Recorder` | struct | frozen | fixed value struct (11 pub fields) |

## `zero-rs-h1`

Source root: `protocols/h1/src/lib.rs` (2 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `H1Carrier` | struct | opaque | opaque struct (private fields) |
| `H1Config` | struct | frozen | config/options struct (10 pub fields); construct via `Default`/`new` |

## `zero-rs-h2`

Source root: `protocols/h2/src/lib.rs` (11 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `H2Carrier` | struct | opaque | opaque struct (private fields) |
| `H2Config` | struct | frozen | config/options struct (19 pub fields); construct via `Default`/`new` |
| `hpack::DEFAULT_TABLE_SIZE` | const | — | constant |
| `hpack::DecodeError` | enum | frozen | error enum (9 variants) |
| `hpack::Decoder` | struct | opaque | opaque struct (private fields) |
| `hpack::Encoder` | struct | opaque | opaque struct (private fields) |
| `hpack::FIELD_OVERHEAD` | const | — | constant |
| `hpack::decode_integer` | fn | — | function |
| `hpack::decode_string` | fn | — | function |
| `hpack::encode_integer` | fn | — | function |
| `hpack::encode_string` | fn | — | function |

## `zero-rs-h3`

Source root: `protocols/h3/src/lib.rs` (70 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `H3Carrier` | struct | opaque | opaque struct (private fields) |
| `H3Config` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `error::ConnectionError` | struct | frozen | fixed value struct (2 pub fields) |
| `error::H3_CLOSED_CRITICAL_STREAM` | const | — | constant |
| `error::H3_CONNECT_ERROR` | const | — | constant |
| `error::H3_EXCESSIVE_LOAD` | const | — | constant |
| `error::H3_FRAME_ERROR` | const | — | constant |
| `error::H3_FRAME_UNEXPECTED` | const | — | constant |
| `error::H3_GENERAL_PROTOCOL_ERROR` | const | — | constant |
| `error::H3_ID_ERROR` | const | — | constant |
| `error::H3_INTERNAL_ERROR` | const | — | constant |
| `error::H3_MESSAGE_ERROR` | const | — | constant |
| `error::H3_MISSING_SETTINGS` | const | — | constant |
| `error::H3_NO_ERROR` | const | — | constant |
| `error::H3_REQUEST_CANCELLED` | const | — | constant |
| `error::H3_REQUEST_INCOMPLETE` | const | — | constant |
| `error::H3_REQUEST_REJECTED` | const | — | constant |
| `error::H3_SETTINGS_ERROR` | const | — | constant |
| `error::H3_STREAM_CREATION_ERROR` | const | — | constant |
| `error::H3_VERSION_FALLBACK` | const | — | constant |
| `error::QPACK_DECODER_STREAM_ERROR` | const | — | constant |
| `error::QPACK_DECOMPRESSION_FAILED` | const | — | constant |
| `error::QPACK_ENCODER_STREAM_ERROR` | const | — | constant |
| `error::name` | fn | — | function |
| `frame::CANCEL_PUSH` | const | — | constant |
| `frame::DATA` | const | — | constant |
| `frame::FrameHeader` | struct | frozen | fixed value struct (2 pub fields) |
| `frame::FrameHeaderReader` | struct | opaque | opaque struct (private fields) |
| `frame::GOAWAY` | const | — | constant |
| `frame::HEADERS` | const | — | constant |
| `frame::MAX_PUSH_ID` | const | — | constant |
| `frame::PUSH_PROMISE` | const | — | constant |
| `frame::SETTINGS` | const | — | constant |
| `frame::Settings` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `frame::encode_frame` | fn | — | function |
| `frame::encode_header` | fn | — | function |
| `frame::is_reserved` | fn | — | function |
| `frame::setting::ENABLE_CONNECT_PROTOCOL` | const | — | constant |
| `frame::setting::IGNORED` | const | — | constant |
| `frame::setting::MAX_FIELD_SECTION_SIZE` | const | — | constant |
| `frame::setting::QPACK_BLOCKED_STREAMS` | const | — | constant |
| `frame::setting::QPACK_MAX_TABLE_CAPACITY` | const | — | constant |
| `frame::setting::is_reserved` | fn | — | function |
| `frame::stream_type::CONTROL` | const | — | constant |
| `frame::stream_type::PUSH` | const | — | constant |
| `frame::stream_type::QPACK_DECODER` | const | — | constant |
| `frame::stream_type::QPACK_ENCODER` | const | — | constant |
| `qpack::DecodeError` | enum | frozen | error enum (6 variants) |
| `qpack::DecoderStream` | struct | opaque | opaque struct (private fields) |
| `qpack::DecoderStreamError` | struct | unit | unit struct |
| `qpack::EncoderStream` | struct | unit | unit struct |
| `qpack::EncoderStreamError` | struct | unit | unit struct |
| `qpack::Field` | struct | frozen | fixed value struct (2 pub fields) |
| `qpack::IntReader` | struct | opaque | opaque struct (private fields) |
| `qpack::MAX_INT` | const | — | constant |
| `qpack::STATIC_TABLE_LEN` | const | — | constant |
| `qpack::decode_field_section` | fn | — | function |
| `qpack::decode_int` | fn | — | function |
| `qpack::decode_string` | fn | — | function |
| `qpack::encode_field` | fn | — | function |
| `qpack::encode_field_section` | fn | — | function |
| `qpack::encode_int` | fn | — | function |
| `qpack::encode_prefix` | fn | — | function |
| `qpack::encode_string` | fn | — | function |
| `qpack::static_entry` | fn | — | function |
| `varint::MAX` | const | — | constant |
| `varint::VarIntReader` | struct | opaque | opaque struct (private fields) |
| `varint::decode` | fn | — | function |
| `varint::encode` | fn | — | function |
| `varint::encoded_len` | fn | — | function |

## `zero-rs-hcodec`

Source root: `protocols/hcodec/src/lib.rs` (17 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `HuffmanError` | enum | frozen | error enum (2 variants) |
| `SlidingCount` | struct | opaque | opaque struct (private fields) |
| `conformance::CASES` | const | — | constant; `cfg(feature = "conformance")` |
| `conformance::Case` | struct | frozen | fixed value struct (2 pub fields); `cfg(feature = "conformance")` |
| `conformance::Part` | enum | frozen | fixed enum (3 variants); `cfg(feature = "conformance")` |
| `date::DATE_LEN` | const | — | constant |
| `date::http_date` | fn | — | function |
| `decode` | fn | — | function |
| `encode` | fn | — | function |
| `encoded_len` | fn | — | function |
| `request::Head` | struct | frozen | fixed value struct (5 pub fields) |
| `request::Malformed` | struct | frozen | newtype/tuple value (1 pub field) |
| `request::check_trailers` | fn | — | function |
| `request::content_length` | fn | — | function |
| `request::request_head` | fn | — | function |
| `request::sendable` | fn | — | function |
| `request::valid_authority` | fn | — | function |

## `zero-rs-http`

Source root: `protocols/http/src/lib.rs` (25 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `EventFilter` | trait | — | trait (1 required, 2 default) |
| `EventIds` | enum | frozen | fixed enum (2 variants) |
| `EventStream` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `Filtered` | enum | frozen | fixed enum (3 variants) |
| `Headers` | struct | opaque | opaque struct (private fields) |
| `HttpBinding` | trait | — | trait (3 required, 11 default) |
| `HttpHandler` | trait | — | trait (7 required, 4 default) |
| `HttpOut` | enum | frozen | fixed enum (6 variants) |
| `HttpRequest` | struct | frozen | fixed value struct (10 pub fields) |
| `HttpResponse` | struct | frozen | fixed value struct (3 pub fields) |
| `Lagging` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `MAX_EVENT_ID` | const | — | constant |
| `Ping` | struct | frozen | fixed value struct (3 pub fields) |
| `State` | type | — | type alias |
| `Step` | enum | frozen | fixed enum (7 variants) |
| `Version` | enum | frozen | fixed enum (3 variants) |
| `WsAction` | enum | frozen | fixed enum (3 variants) |
| `WsSession` | trait | — | trait (3 required, 0 default) |
| `body_limit_within` | fn | — | function |
| `count_too_large` | fn | — | function |
| `event_id` | fn | — | function |
| `hand_over` | fn | — | function |
| `percent_decode` | fn | — | function |
| `position_text` | fn | — | function |
| `reason` | fn | — | function |

## `zero-rs-io`

Source root: `crates/io/src/lib.rs` (349 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AlignedBuf` | struct | opaque | opaque struct (private fields) |
| `AlignedPool` | struct | opaque | opaque struct (private fields) |
| `Clock` | trait | — | trait (2 required, 0 default) |
| `Dir` | trait | — | trait (12 required, 11 default) |
| `DirLock` | struct | opaque | opaque struct (private fields) |
| `Doorbell` | struct | opaque | opaque struct (private fields) |
| `Faults` | struct | frozen | fixed value struct (27 pub fields) |
| `File` | trait | — | trait (8 required, 12 default) |
| `IoBuf` | type | — | type alias |
| `MAX_WRITES_IN_FLIGHT` | const | — | constant |
| `MAX_WRITE_UNIT` | const | — | constant |
| `MIN_WRITE_UNIT` | const | — | constant |
| `Pending` | trait | — | trait (1 required, 1 default) |
| `ReadOnlyDir` | struct | opaque | opaque struct (private fields) |
| `Ready` | struct | frozen | newtype/tuple value (1 pub field) |
| `Resubmits` | struct | frozen | fixed value struct (2 pub fields) |
| `RingSetup` | enum | frozen | fixed enum (4 variants) |
| `SimClock` | struct | opaque | opaque struct (private fields) |
| `SimDisk` | struct | opaque | opaque struct (private fields) |
| `SimStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (41 pub fields) |
| `StdDir` | struct | opaque | opaque struct (private fields) |
| `StdOptions` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `StdStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (21 pub fields) |
| `SyncMode` | enum | frozen | fixed enum (2 variants) |
| `SystemClock` | struct | opaque | opaque struct (private fields) |
| `UnsupportedWriteUnit` | struct | opaque | opaque struct (private fields) |
| `check_name` | fn | — | function |
| `check_write_unit` | fn | — | function |
| `checked_write_unit` | fn | — | function |
| `keep_ring_workers_on` | fn | — | function |
| `ktls::DEFAULT_TLS_SLAB_BUF_CAP` | const | — | constant |
| `ktls::DEFAULT_TLS_SLAB_MAX_POOLED` | const | — | constant |
| `ktls::DEFAULT_TLS_SLAB_MAX_RETAINED_CAP` | const | — | constant |
| `ktls::KtlsAes128GcmKeys` | struct | opaque | opaque struct (private fields) |
| `ktls::KtlsAes256GcmKeys` | struct | opaque | opaque struct (private fields) |
| `ktls::KtlsChaCha20Poly1305Keys` | struct | opaque | opaque struct (private fields) |
| `ktls::KtlsProbeResult` | struct | frozen | fixed value struct (5 pub fields) |
| `ktls::KtlsTrafficKeys` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `ktls::KtlsVersion` | enum | frozen | fixed enum (2 variants) |
| `ktls::MIN_KTLS_KERNEL_VERSION` | const | — | constant |
| `ktls::TLS_1_2_VERSION` | const | — | constant |
| `ktls::TLS_1_3_VERSION` | const | — | constant |
| `ktls::TLS_CIPHER_AES_GCM_128` | const | — | constant |
| `ktls::TLS_CIPHER_AES_GCM_256` | const | — | constant |
| `ktls::TLS_CIPHER_CHACHA20_POLY1305` | const | — | constant |
| `ktls::TLS_GET_RECORD_TYPE` | const | — | constant |
| `ktls::TLS_RECORD_TYPE_ALERT` | const | — | constant |
| `ktls::TLS_RECORD_TYPE_APPLICATION_DATA` | const | — | constant |
| `ktls::TLS_RECORD_TYPE_HANDSHAKE` | const | — | constant |
| `ktls::TLS_RX` | const | — | constant |
| `ktls::TLS_SET_RECORD_TYPE` | const | — | constant |
| `ktls::TLS_TX` | const | — | constant |
| `ktls::TlsBufGuard` | struct | opaque | opaque struct (private fields) |
| `ktls::TlsBufferSlab` | struct | opaque | opaque struct (private fields) |
| `ktls::TlsBufferSlabStats` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `ktls::TlsDataPath` | enum | frozen | fixed enum (2 variants) |
| `ktls::TlsSlabConfig` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `ktls::checkout_thread_tls_buf` | fn | — | function |
| `ktls::decide_ktls_probe` | fn | — | function |
| `ktls::drain_thread_tls_slab` | fn | — | function |
| `ktls::install_ktls` | fn | — | function |
| `ktls::install_ktls_aes256_gcm` | fn | — | function |
| `ktls::is_ktls_control_record_error` | fn | — | function |
| `ktls::parse_linux_kernel_version` | fn | — | function |
| `ktls::probe_ktls_support` | fn | — | function |
| `ktls::proc_modules_has_tls` | fn | — | function |
| `ktls::recv_ktls_control_record` | fn | — | function |
| `ktls::send_ktls_close_notify` | fn | — | function |
| `ktls::thread_tls_slab_stats` | fn | — | function |
| `mem::CAP_IPC_LOCK` | const | — | constant |
| `mem::HUGE_PAGE` | const | — | constant |
| `mem::Region` | struct | frozen | fixed value struct (2 pub fields) |
| `mem::added` | fn | — | function |
| `mem::holds_capability` | fn | — | function |
| `mem::huge_page_mode` | fn | — | function |
| `mem::lock_all` | fn | — | function |
| `mem::offer_huge_pages` | fn | — | function |
| `mem::populate` | fn | — | function |
| `mem::private_regions` | fn | — | function |
| `mem::regions_in` | fn | — | function |
| `mem::unlock_all` | fn | — | function |
| `nvme::DEFAULT_MAX_TRANSFER_BYTES` | const | — | constant |
| `nvme::DEFAULT_RING_ENTRIES` | const | — | constant |
| `nvme::MAX_RING_ENTRIES` | const | — | constant |
| `nvme::NVME_ADMIN_IDENTIFY` | const | — | constant |
| `nvme::NVME_CMD_FLUSH` | const | — | constant |
| `nvme::NVME_CMD_READ` | const | — | constant |
| `nvme::NVME_CMD_WRITE` | const | — | constant |
| `nvme::NVME_IDENTIFY_BYTES` | const | — | constant |
| `nvme::NVME_IDENTIFY_CNS_CTRL` | const | — | constant |
| `nvme::NVME_IDENTIFY_CNS_NS` | const | — | constant |
| `nvme::NVME_IOCTL_ADMIN_CMD` | const | — | constant |
| `nvme::NVME_IOCTL_ID` | const | — | constant |
| `nvme::NVME_IOCTL_MAGIC` | const | — | constant |
| `nvme::NVME_MAX_BLOCKS_PER_CMD` | const | — | constant |
| `nvme::NVME_MAX_BLOCK_BYTES` | const | — | constant |
| `nvme::NVME_MIN_BLOCK_BYTES` | const | — | constant |
| `nvme::NVME_RW_FUA` | const | — | constant |
| `nvme::NVME_URING_CMD_ADMIN` | const | — | constant |
| `nvme::NVME_URING_CMD_ADMIN_VEC` | const | — | constant |
| `nvme::NVME_URING_CMD_BYTES` | const | — | constant |
| `nvme::NVME_URING_CMD_IO` | const | — | constant |
| `nvme::NVME_URING_CMD_IO_VEC` | const | — | constant |
| `nvme::NvmeAdminCmd` | struct | frozen | fixed value struct (18 pub fields) |
| `nvme::NvmeError` | enum | frozen | error enum (2 variants) |
| `nvme::NvmeGeometry` | struct | frozen | fixed value struct (4 pub fields) |
| `nvme::NvmeNamespace` | struct | opaque | opaque struct (private fields); `cfg(target_os = "linux")` |
| `nvme::NvmeNamespaceIdentity` | struct | frozen | fixed value struct (9 pub fields) |
| `nvme::NvmeOptions` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `nvme::NvmeStatus` | struct | opaque | opaque struct (private fields) |
| `nvme::NvmeUringCmd` | struct | frozen | fixed value struct (18 pub fields) |
| `nvme::URING_CMD_SQE_BYTES` | const | — | constant |
| `nvme::decode_cqe_result` | fn | — | function |
| `nvme::discover_nvme_generic` | fn | — | function |
| `nvme::encode_flush` | fn | — | function |
| `nvme::encode_identify_controller` | fn | — | function |
| `nvme::encode_identify_namespace` | fn | — | function |
| `nvme::encode_read` | fn | — | function |
| `nvme::encode_read_with_fua` | fn | — | function |
| `nvme::encode_write_fua` | fn | — | function |
| `nvme::linux_io` | fn | — | function |
| `nvme::linux_ioc` | fn | — | function |
| `nvme::linux_iowr` | fn | — | function |
| `nvme::parse_identify_controller_mdts` | fn | — | function |
| `nvme::parse_identify_namespace` | fn | — | function |
| `nvme::parse_nvme_generic_name` | fn | — | function |
| `page_size` | fn | — | function |
| `rdma::Unavailable` | enum | frozen | fixed enum (5 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::BOUND` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Drained` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::FRAGMENT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Filled` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::MIN_RNR_TIMER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::NO_BUFFER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::OTHER_SENDS` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Outcome` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Owner` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::PROVIDER_KIB` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Peer` | struct | frozen | fixed value struct (4 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Posting` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::RECV_MARKER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::RETRY_COUNT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::RNR_RETRY` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::SEND_MARKER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::SIGNAL_EVERY` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::SelfTestFailed` | enum | frozen | fixed enum (6 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Shape` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::State` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Stats` | struct | non_exhaustive | `#[non_exhaustive]` struct (9 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::TIMEOUT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::WorkId` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::Writing` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::check_memlock` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::cq_entries` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::memlock_limit_kib` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::memlock_needed_kib` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::buffers::self_test` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::AAD_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::CREDIT_MASK` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::CounterClosed` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Cursor` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::EPOCH_FRAGMENTS` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::EPOCH_SHIFT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::FLAG_SEALED` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::FrameError` | enum | frozen | error enum (22 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::HEADER_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Header` | struct | frozen | fixed value struct (9 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::IMMEDIATE_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Immediate` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Kind` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Lane` | enum | frozen | fixed enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::MAX_SEALED_PAYLOAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::MAX_UNSEALED_PAYLOAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::MESSAGE_LEN_PREFIX` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::MIN_MESSAGE_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::NONCE_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Parsed` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Reader` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::RecordingSeal` | struct | opaque | opaque struct (private fields); `cfg(any(test, feature = "rdma-stand-in"))` |
| `rdma::frame::Refused` | struct | unit | unit struct; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::SEALED_OVERHEAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::SENDER_AT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Seal` | trait | — | trait (2 required, 0 default); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::SendCounter` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::TAG_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::UNSEALED_OVERHEAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::VERSION` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::WriteError` | enum | frozen | error enum (8 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Writer` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::Written` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::associated_data` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::fragment_crc` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::key_epoch` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::max_payload` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::min_fragment_len` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::nonce` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::frame::sender_of` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::Interface` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::SOFTWARE_VENDOR_IDS` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::SoftwareSigns` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::Sysfs` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::choose_gid` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::gid_of_address` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::interface_of` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::net::software_signs` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::stand_in::BadContext` | enum | frozen | fixed enum (8 variants); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Channel` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::CompletionSpec` | struct | frozen | fixed value struct (6 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Context` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Cq` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::DeviceSpec` | struct | frozen | fixed value struct (8 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Event` | enum | frozen | fixed enum (9 variants); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::EVENT_CQ_ERR` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Fabric` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Faults` | struct | frozen | fixed value struct (19 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::HARDWARE_VENDOR_ID` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::MTU_1024` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::PORT_DOWN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Pd` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::PortSpec` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::QPS_RESET` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Qp` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::ReceiveSpec` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::RecordedSend` | struct | frozen | fixed value struct (4 pub fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Region` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::SOFTWARE_VENDOR_ID` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::StandIn` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::Transform` | enum | frozen | fixed enum (9 variants); `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::WC_LOC_LEN_ERR` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::WC_REM_INV_REQ_ERR` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::stand_in::WC_RETRY_EXC_ERR` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu")); cfg(feature = "rdma-stand-in")` |
| `rdma::verbs::About` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Access` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::AsyncEvent` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Change` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Channel` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Completion` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Context` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Cq` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Depths` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::DeviceFacts` | struct | frozen | fixed value struct (6 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Failed` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Gid` | struct | frozen | fixed value struct (4 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::GidKind` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Kept` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::LibVerbs` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::LinkLayer` | enum | frozen | fixed enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Memory` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Pd` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::PortFacts` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::PostFailed` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Qp` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::QpFacts` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::RecvRequest` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Refused` | enum | frozen | fixed enum (8 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Region` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Registered` | trait | — | trait (2 required, 0 default); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Route` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::SendRequest` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::Verbs` | trait | — | trait (29 required, 0 default); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::verbs::mtu_bytes` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `resubmits` | fn | — | function |
| `shm::CACHE_LINE` | const | — | constant |
| `shm::DEFAULT_MAX_FRAME` | const | — | constant |
| `shm::DEFAULT_RING_CAP` | const | — | constant |
| `shm::DecodedRing` | struct | frozen | fixed value struct (4 pub fields) |
| `shm::DecodedRings` | struct | frozen | fixed value struct (3 pub fields) |
| `shm::FRAME_HEADER_LEN` | const | — | constant |
| `shm::HANDSHAKE_MAGIC` | const | — | constant |
| `shm::HANDSHAKE_REQ_LEN` | const | — | constant |
| `shm::HANDSHAKE_RESP_LEN` | const | — | constant |
| `shm::HANDSHAKE_VERSION` | const | — | constant |
| `shm::HEADER_SIZE` | const | — | constant |
| `shm::MAGIC` | const | — | constant |
| `shm::MAX_PASS_FDS` | const | — | constant |
| `shm::MAX_PIPE_DRAIN` | const | — | constant |
| `shm::MAX_RING_CAP` | const | — | constant |
| `shm::META_SIZE` | const | — | constant |
| `shm::MIN_RING_CAP` | const | — | constant |
| `shm::OFFSET_C2S_CLOSED` | const | — | constant |
| `shm::OFFSET_C2S_HEAD` | const | — | constant |
| `shm::OFFSET_C2S_TAIL` | const | — | constant |
| `shm::OFFSET_RESERVED_START` | const | — | constant |
| `shm::OFFSET_S2C_CLOSED` | const | — | constant |
| `shm::OFFSET_S2C_HEAD` | const | — | constant |
| `shm::OFFSET_S2C_TAIL` | const | — | constant |
| `shm::PeerCred` | struct | frozen | fixed value struct (3 pub fields) |
| `shm::PeerUidRule` | enum | frozen | fixed enum (3 variants) |
| `shm::ReadStatus` | enum | frozen | fixed enum (3 variants) |
| `shm::Role` | enum | frozen | fixed enum (2 variants) |
| `shm::ShmConfig` | struct | frozen | config/options struct (2 pub fields); construct via `Default`/`new` |
| `shm::ShmError` | enum | frozen | error enum (5 variants) |
| `shm::ShmHeader` | struct | frozen | fixed value struct (4 pub fields) |
| `shm::ShmLinkWake` | struct | opaque | opaque struct (private fields) |
| `shm::ShmMapping` | struct | opaque | opaque struct (private fields) |
| `shm::ShmRawClientConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `shm::ShmRawHandshake` | struct | frozen | fixed value struct (5 pub fields) |
| `shm::ShmRawServerConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `shm::ShmReceiver` | struct | opaque | opaque struct (private fields) |
| `shm::ShmSender` | struct | opaque | opaque struct (private fields) |
| `shm::ShmServerHandshake` | struct | opaque | opaque struct (private fields) |
| `shm::ShmWake` | struct | opaque | opaque struct (private fields) |
| `shm::ShmWakeMode` | enum | frozen | fixed enum (3 variants) |
| `shm::VERSION` | const | — | constant |
| `shm::accept_shm_raw` | fn | — | function |
| `shm::connect_shm_raw` | fn | — | function |
| `shm::decode_ring_from_bytes` | fn | — | function |
| `shm::decode_single_ring` | fn | — | function |
| `shm::encode_header` | fn | — | function |
| `shm::mapping_size` | fn | — | function |
| `shm::parse_header` | fn | — | function |
| `shm::peer_credentials` | fn | — | function |
| `shm::recv_fds` | fn | — | function |
| `shm::send_fds` | fn | — | function |
| `system::Stop` | struct | opaque | opaque struct (private fields) |
| `system::disk_space` | fn | — | function |
| `system::free_bytes` | fn | — | function |
| `system::on_stop` | fn | — | function |
| `system::set_busy_poll` | fn | — | function |
| `system::total_bytes` | fn | — | function |
| `system::wait_readable` | fn | — | function |
| `system::wait_readable_fds` | fn | — | function |
| `system::wait_writable` | fn | — | function |
| `thread::CoreSet` | struct | opaque | opaque struct (private fields) |
| `thread::KeptOn` | struct | opaque | opaque struct (private fields) |
| `thread::MAX_CORES` | const | — | constant |
| `thread::PinError` | struct | frozen | fixed value struct (2 pub fields) |
| `thread::Visit` | struct | opaque | opaque struct (private fields) |
| `thread::allowed_cores` | fn | — | function |
| `thread::available_cores` | fn | — | function |
| `thread::can_pin` | fn | — | function |
| `thread::keep_unpinned_on` | fn | — | function |
| `thread::pin_error` | fn | — | function |
| `thread::pin_to_core` | fn | — | function |
| `thread::set_affinity` | fn | — | function |
| `thread::spawn` | fn | — | function |
| `thread::unpinned_kept_on` | fn | — | function |
| `thread::visit` | fn | — | function |
| `uring_buf_ring::BufLease` | struct | opaque | opaque struct (private fields) |
| `uring_buf_ring::BufRingConfig` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `uring_buf_ring::DEFAULT_BUF_COUNT` | const | — | constant |
| `uring_buf_ring::DEFAULT_BUF_SIZE` | const | — | constant |
| `uring_buf_ring::DEFAULT_RECV_SQ_ENTRIES` | const | — | constant |
| `uring_buf_ring::INTERNAL_TAG_BIT` | const | — | constant |
| `uring_buf_ring::MultishotRecvSupport` | enum | frozen | fixed enum (2 variants) |
| `uring_buf_ring::ProvidedBufPool` | struct | opaque | opaque struct (private fields) |
| `uring_buf_ring::ProvidedBufPoolStats` | struct | frozen | stats/report struct (11 pub fields); read via field access |
| `uring_buf_ring::RecvCompletion` | enum | frozen | fixed enum (4 variants) |
| `uring_buf_ring::UringRecvRing` | struct | opaque | opaque struct (private fields) |
| `uring_buf_ring::is_uring_canceled_error` | fn | — | function |
| `uring_buf_ring::probe_multishot_recv_support` | fn | — | function |

## `zero-rs-jmap`

Source root: `protocols/jmap/src/lib.rs` (16 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ACCESS_CHANGED` | const | — | constant |
| `API_PATH` | const | — | constant |
| `Account` | struct | frozen | fixed value struct (4 pub fields) |
| `CORE_CAPABILITY` | const | — | constant |
| `DOWNLOAD_PATH` | const | — | constant |
| `EVENT_SOURCE_PATH` | const | — | constant |
| `JmapBinding` | struct | opaque | opaque struct (private fields) |
| `JmapConfig` | struct | frozen | config/options struct (21 pub fields); construct via `Default`/`new` |
| `JsonObject` | type | — | type alias |
| `MAX_EVENT_ACCOUNTS` | const | — | constant |
| `MethodKind` | enum | frozen | fixed enum (2 variants) |
| `REQUEST_NAME` | const | — | constant |
| `SESSION_PATH` | const | — | constant |
| `SESSION_QUERY` | const | — | constant |
| `UPLOAD_PATH` | const | — | constant |
| `WELL_KNOWN_PATH` | const | — | constant |

## `zero-rs-mqtt`

Source root: `protocols/mqtt/src/lib.rs` (24 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `CONNECT_NAME` | const | — | constant |
| `MqttCarrier` | struct | opaque | opaque struct (private fields) |
| `MqttConfig` | struct | frozen | config/options struct (13 pub fields); construct via `Default`/`new` |
| `SessionLimits` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `Sessions` | struct | opaque | opaque struct (private fields) |
| `codec::Connack` | struct | frozen | fixed value struct (2 pub fields) |
| `codec::Connect` | struct | frozen | fixed value struct (6 pub fields) |
| `codec::DecodeError` | enum | frozen | error enum (11 variants) |
| `codec::Decoder` | struct | opaque | opaque struct (private fields) |
| `codec::EncodeError` | enum | frozen | error enum (3 variants) |
| `codec::MAX_REMAINING_LENGTH` | const | — | constant |
| `codec::PROTOCOL_LEVEL` | const | — | constant |
| `codec::Packet` | enum | frozen | fixed enum (11 variants) |
| `codec::Publish` | struct | frozen | fixed value struct (5 pub fields) |
| `codec::ReturnCode` | enum | frozen | fixed enum (6 variants) |
| `codec::SUBACK_FAILURE` | const | — | constant |
| `codec::Suback` | struct | frozen | fixed value struct (2 pub fields) |
| `codec::Subscribe` | struct | frozen | fixed value struct (2 pub fields) |
| `codec::SubscribeRequest` | struct | frozen | fixed value struct (2 pub fields) |
| `codec::Unsubscribe` | struct | frozen | fixed value struct (2 pub fields) |
| `codec::Will` | struct | frozen | fixed value struct (4 pub fields) |
| `codec::encode` | fn | — | function |
| `codec::encode_publish_head` | fn | — | function |
| `codec::put_remaining_length` | fn | — | function |

## `zero-rs-runtime`

Source root: `crates/runtime/src/lib.rs` (408 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ARCHIVE_CAUSE` | const | — | constant |
| `AcceptLossResult` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `ActiveMembers` | struct | frozen | fixed value struct (14 pub fields) |
| `AdminCommand` | enum | non_exhaustive | `#[non_exhaustive]` enum (12 variants) |
| `AdminCommandStatus` | enum | frozen | fixed enum (5 variants) |
| `AdminHandle` | struct | opaque | opaque struct (private fields) |
| `AdminNodeSnapshot` | struct | frozen | fixed value struct (3 pub fields) |
| `AdminOutcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (11 variants) |
| `AdminQueueError` | enum | frozen | error enum (2 variants) |
| `AdmissionClass` | enum | frozen | fixed enum (2 variants) |
| `AdmissionShedError` | struct | frozen | fixed value struct (3 pub fields) |
| `AdmissionShedReason` | enum | frozen | fixed enum (3 variants) |
| `ArchiveFollowerConfig` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `ArchiveFollowerHealth` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `ArchiveFollowerStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (17 pub fields) |
| `ArchivePeerContext` | struct | frozen | fixed value struct (5 pub fields) |
| `ArchiveRole` | enum | frozen | fixed enum (2 variants) |
| `ArchiveScrubOutcome` | struct | frozen | fixed value struct (2 pub fields) |
| `AtomicLatencyBreakdown` | struct | opaque | opaque struct (private fields); `cfg(feature = "latency-breakdown")` |
| `BACKGROUND_TENANT_PREFIX` | const | — | constant |
| `BlobEvictingWatermarkListener` | struct | opaque | opaque struct (private fields) |
| `BlobSummary` | struct | frozen | public-field struct |
| `BreachWindow` | struct | frozen | fixed value struct (3 pub fields) |
| `BreakdownHistogram` | struct | opaque | opaque struct (private fields); `cfg(feature = "latency-breakdown")` |
| `Builder` | struct | opaque | opaque struct (private fields) |
| `CATCHUP_TENANT_PREFIX` | const | — | constant |
| `Call` | struct | opaque | opaque struct (private fields) |
| `Cl5Status` | struct | frozen | fixed value struct (4 pub fields) |
| `DEFAULT_ARCHIVE_CHUNK_BYTES` | const | — | constant |
| `DEFAULT_ARCHIVE_SCRUB_INTERVAL` | const | — | constant |
| `DEFAULT_BACKGROUND_CEILING_PCT` | const | — | constant |
| `DEFAULT_INGRESS_MAX_DEPTH` | const | — | constant |
| `DEFAULT_INGRESS_RETRY_AFTER_MS` | const | — | constant |
| `DEFAULT_LOG_QUEUE_CAPACITY` | const | — | constant |
| `DEFAULT_MAX_BACKGROUND_QUEUE` | const | — | constant |
| `DEFAULT_MAX_MOVES` | const | — | constant |
| `DEFAULT_MAX_ONLINE_QUEUE` | const | — | constant |
| `DEFAULT_OBSERVER_CATCH_UP_BATCH` | const | — | constant |
| `DEFAULT_OBSERVER_POLL_INTERVAL` | const | — | constant |
| `DEFAULT_OBSERVER_RING_CAPACITY` | const | — | constant |
| `DEFAULT_TICK_BUDGET` | const | — | constant |
| `DEFAULT_VIEW_PIN_BYTES` | const | — | constant |
| `DEFAULT_WATERMARK_EVICT_TARGET_PCT` | const | — | constant |
| `DEFAULT_WATERMARK_POLL_INTERVAL` | const | — | constant |
| `DeltaSyncBridge` | struct | opaque | opaque struct (private fields) |
| `DeviceBudgetBusy` | enum | frozen | fixed enum (2 variants) |
| `DeviceReadPermit` | struct | opaque | opaque struct (private fields) |
| `DeviceTransferConfig` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `DeviceTransferStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (11 pub fields) |
| `DirStorage` | struct | private-constructor | constructor-built (3 pub fields, 9 private fields) |
| `DiskCall` | enum | frozen | fixed enum (7 variants) |
| `DiskCalls` | struct | frozen | fixed value struct (8 pub fields) |
| `DiskStats` | struct | frozen | stats/report struct (12 pub fields); read via field access |
| `DiskStep` | struct | frozen | fixed value struct (3 pub fields) |
| `DiskTransferHub` | struct | opaque | opaque struct (private fields) |
| `DroppedMessage` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `DrrStats` | struct | frozen | stats/report struct (4 pub fields); read via field access |
| `EdgeEvent` | enum | frozen | fixed enum (3 variants) |
| `EdgePort` | struct | opaque | opaque struct (private fields) |
| `EdgeRelease` | struct | frozen | fixed value struct (2 pub fields) |
| `EventKind` | enum | non_exhaustive | `#[non_exhaustive]` enum (27 variants) |
| `EventLevel` | enum | frozen | enum (3 variants) |
| `EventSink` | trait | — | trait (1 required, 2 default) |
| `EventSinkHandle` | struct | opaque | opaque struct (private fields) |
| `ExpectedChange` | enum | frozen | fixed enum (5 variants) |
| `FleetBlock` | struct | frozen | fixed value struct (8 pub fields) |
| `FleetError` | enum | non_exhaustive | `#[non_exhaustive]` enum (8 variants) |
| `FleetHintStats` | struct | opaque | opaque struct (private fields) |
| `FleetMember` | struct | frozen | fixed value struct (4 pub fields) |
| `FleetOpen` | enum | frozen | fixed enum (2 variants) |
| `FleetRepair` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `FollowerKind` | enum | frozen | fixed enum (4 variants) |
| `FollowerLag` | struct | frozen | fixed value struct (8 pub fields) |
| `ForgetResult` | struct | frozen | fixed value struct (4 pub fields) |
| `GossipConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `GossipDropReason` | enum | frozen | fixed enum (7 variants) |
| `GossipHandleOutcome` | struct | frozen | fixed value struct (5 pub fields) |
| `GossipOutbound` | struct | frozen | fixed value struct (2 pub fields) |
| `GossipStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (24 pub fields) |
| `GroupConfig` | struct | private-constructor | constructor-built (23 pub fields, 10 private fields) |
| `GroupStats` | struct | frozen | stats/report struct (5 pub fields); read via field access |
| `GroupTimeNote` | struct | frozen | fixed value struct (4 pub fields) |
| `HandOffs` | struct | frozen | fixed value struct (15 pub fields) |
| `Handle` | struct | opaque | opaque struct (private fields) |
| `Health` | struct | non_exhaustive | `#[non_exhaustive]` struct (49 pub fields) |
| `IDLE_POLL_EVERY` | const | — | constant |
| `Inbound` | trait | — | trait (1 required, 4 default) |
| `IngressCapConfig` | struct | frozen | config/options struct (2 pub fields); construct via `Default`/`new` |
| `IngressGate` | struct | opaque | opaque struct (private fields) |
| `IngressOverloaded` | struct | frozen | fixed value struct (3 pub fields) |
| `IngressPermit` | struct | opaque | opaque struct (private fields) |
| `IngressStats` | struct | frozen | stats/report struct (6 pub fields); read via field access |
| `JoinResult` | struct | frozen | fixed value struct (6 pub fields) |
| `KEPT_ADMIN_OUTCOMES` | const | — | constant |
| `KeyPlacement` | struct | frozen | fixed value struct (3 pub fields) |
| `LATENCY_CALL_SPIN` | const | — | constant |
| `LATENCY_DISK_SPIN` | const | — | constant |
| `LATENCY_LINK_SPIN` | const | — | constant |
| `LatencyBreakdown` | struct | opaque | opaque struct (private fields); `cfg(feature = "latency-breakdown")` |
| `LearnerMove` | struct | frozen | fixed value struct (1 pub field) |
| `LearnerMoveInfo` | struct | frozen | fixed value struct (2 pub fields) |
| `LinkConfig` | struct | frozen | config/options struct (15 pub fields); construct via `Default`/`new` |
| `LinkRefusal` | enum | non_exhaustive | `#[non_exhaustive]` enum (7 variants) |
| `LinkRefused` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `LinkSecurity` | trait | — | trait (2 required, 1 default) |
| `LinkStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (32 pub fields) |
| `LinkStream` | trait | — | trait (0 required, 1 default) |
| `LogEventSink` | struct | opaque | opaque struct (private fields) |
| `LogFormat` | enum | frozen | enum (2 variants) |
| `MAX_ADMIN_QUEUE` | const | — | constant |
| `MAX_ARCHIVE_CHUNK_BYTES` | const | — | constant |
| `MAX_REPAIR_SEGMENT_BYTES` | const | — | constant |
| `MAX_RUN_BOOK` | const | — | constant |
| `MembershipError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (15 variants) |
| `ModeDecision` | enum | frozen | fixed enum (5 variants) |
| `NamespaceMigrating` | struct | opaque | opaque struct (private fields) |
| `NamespaceMigratingState` | struct | opaque | opaque struct (private fields) |
| `NamespaceMigrationOptions` | struct | frozen | config/options struct (8 pub fields); construct via `Default`/`new` |
| `NamespaceMigrationReport` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `NamespacePartition` | struct | opaque | opaque struct (private fields) |
| `NamespacePartitionConfig` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `NamespaceStateSlice` | trait | — | trait (5 required, 2 default) |
| `NewGroupResult` | struct | frozen | fixed value struct (4 pub fields) |
| `Next` | struct | opaque | opaque struct (private fields) |
| `NodePartitionRole` | struct | frozen | fixed value struct (2 pub fields) |
| `NodePlacementSnapshot` | struct | frozen | fixed value struct (8 pub fields) |
| `NoopEventSink` | struct | unit | unit struct |
| `Notify` | trait | — | trait (1 required, 0 default) |
| `NowAdmission` | enum | frozen | fixed enum (2 variants) |
| `ObserverCatchUpDriver` | struct | opaque | opaque struct (private fields) |
| `ObserverConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `ObserverCursorPin` | struct | opaque | opaque struct (private fields) |
| `ObserverDrainStats` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `ObserverStepOutcome` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `ObserverWorker` | struct | opaque | opaque struct (private fields) |
| `OperationalEvent` | struct | non_exhaustive | `#[non_exhaustive]` struct |
| `Origin` | struct | non_exhaustive | `#[non_exhaustive]` struct (4 pub fields) |
| `OwnedIngressPermit` | struct | opaque | opaque struct (private fields) |
| `PartitionArchive` | struct | opaque | opaque struct (private fields) |
| `PartitionBlobCounters` | struct | frozen | stats/report struct (4 pub fields); read via field access |
| `PartitionDrr` | struct | opaque | opaque struct (private fields) |
| `PartitionMembers` | struct | frozen | fixed value struct (4 pub fields) |
| `PartitionMigrationError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (9 variants) |
| `PartitionPlacementSnapshot` | struct | frozen | fixed value struct (9 pub fields) |
| `PartitionSlotState` | enum | frozen | fixed enum (3 variants) |
| `PartitionStats` | struct | frozen | stats/report struct (13 pub fields); read via field access |
| `PartitionTransferDriver` | struct | opaque | opaque struct (private fields) |
| `PartitionTransferHandle` | struct | opaque | opaque struct (private fields) |
| `PartitionWake` | struct | opaque | opaque struct (private fields) |
| `PartitionWormRestore` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `PathCounts` | struct | frozen | fixed value struct (4 pub fields) |
| `PeerFetchOutcome` | enum | frozen | fixed enum (5 variants) |
| `PeerFetchTarget` | struct | frozen | fixed value struct (4 pub fields) |
| `PeerLinks` | trait | — | trait (4 required, 10 default) |
| `PlacementGossip` | struct | opaque | opaque struct (private fields) |
| `PlacementSnapshot` | struct | frozen | fixed value struct (7 pub fields) |
| `PollMode` | enum | frozen | fixed enum (2 variants) |
| `PostImportFailure` | struct | non_exhaustive | `#[non_exhaustive]` struct (8 pub fields) |
| `PostImportStage` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `PriorityAdmissionConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `PriorityAdmissionController` | struct | opaque | opaque struct (private fields) |
| `PriorityAdmissionStats` | struct | frozen | stats/report struct (13 pub fields); read via field access |
| `Profile` | enum | frozen | fixed enum (2 variants) |
| `REDACTED` | const | — | constant |
| `REFUSAL_RATE_LIMIT_PER_SEC` | const | — | constant |
| `RdmaConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `RdmaMode` | enum | frozen | fixed enum (3 variants) |
| `RdmaPoll` | enum | frozen | fixed enum (2 variants) |
| `RebuildViewResult` | struct | frozen | fixed value struct (3 pub fields) |
| `ReleaseHold` | struct | opaque | opaque struct (private fields) |
| `RemotePacingGrant` | struct | frozen | fixed value struct (6 pub fields) |
| `ReplicaDirs` | struct | frozen | fixed value struct (4 pub fields) |
| `ReplicaLagInfo` | struct | frozen | fixed value struct (7 pub fields) |
| `RequestStamps` | struct | frozen | fixed value struct (9 pub fields); `cfg(feature = "latency-breakdown")` |
| `Resident` | trait | — | trait (9 required, 2 default) |
| `ResidentClose` | enum | frozen | fixed enum (2 variants) |
| `ResidentExit` | enum | frozen | fixed enum (4 variants) |
| `ResidentHandle` | struct | opaque | opaque struct (private fields) |
| `ResidentWaker` | trait | — | trait (1 required, 0 default) |
| `RunAt` | struct | frozen | fixed value struct (3 pub fields) |
| `RunBook` | struct | frozen | fixed value struct (2 pub fields) |
| `RunEntry` | struct | frozen | fixed value struct (2 pub fields) |
| `Runtime` | struct | opaque | opaque struct (private fields) |
| `RuntimeConfig` | struct | frozen | config/options struct (65 pub fields); construct via `Default`/`new` |
| `RuntimeError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (10 variants) |
| `RuntimeErrorCode` | enum | frozen | fixed enum (10 variants) |
| `RuntimeErrorRow` | struct | frozen | fixed value struct (4 pub fields) |
| `RuntimeMigrationAnswer` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `RuntimeMigrationCommand` | enum | non_exhaustive | `#[non_exhaustive]` enum (7 variants) |
| `RuntimeMigrationFact` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `RuntimeMigrationQuery` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `RuntimeMigrationRejection` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `RuntimeMigrationReply` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `RuntimeNamespaceImage` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `RuntimeNamespaceMigrationError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (6 variants) |
| `RuntimeNamespaceMigrationReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (9 pub fields) |
| `RuntimeNamespaceTableRow` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `RuntimeWatermarkConfig` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `STEP_COUNT` | const | — | constant; `cfg(feature = "latency-breakdown")` |
| `STEP_NAMES` | const | — | constant; `cfg(feature = "latency-breakdown")` |
| `SegmentDiskStats` | struct | frozen | public-field struct |
| `ServeOutcome` | enum | frozen | fixed enum (4 variants) |
| `Sleeps` | struct | frozen | fixed value struct (5 pub fields) |
| `StepLatency` | struct | frozen | fixed value struct (6 pub fields); `cfg(feature = "latency-breakdown")` |
| `Storage` | trait | — | trait (5 required, 13 default) |
| `Subscription` | struct | opaque | opaque struct (private fields) |
| `SweepHoldEvalParams` | struct | frozen | fixed value struct (6 pub fields) |
| `SweepHoldSink` | trait | — | trait (1 required, 0 default) |
| `System` | struct | opaque | opaque struct (private fields) |
| `SystemEvent` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `SystemFeed` | struct | opaque | opaque struct (private fields) |
| `TRANSFER_PACED_DETAIL` | const | — | constant |
| `TcpLinks` | struct | opaque | opaque struct (private fields) |
| `TickCursor` | struct | opaque | opaque struct (private fields) |
| `TickDispatchReport` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `TimedOut` | struct | unit | unit struct |
| `Times` | struct | opaque | opaque struct (private fields) |
| `TransferChunkFrame` | struct | frozen | fixed value struct (3 pub fields) |
| `TransferDriverError` | enum | frozen | error enum (7 variants) |
| `TransferStreamOffer` | struct | frozen | fixed value struct (6 pub fields) |
| `Unanswered` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `View` | struct | opaque | opaque struct (private fields) |
| `WormRestoreReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `WriteCriticality` | enum | frozen | fixed enum (2 variants) |
| `WriteOutcome` | struct | frozen | fixed value struct (3 pub fields) |
| `archive_overloaded_refusal` | fn | — | function |
| `begin_namespace_migration` | fn | — | function |
| `classify_tenant_bytes` | fn | — | function |
| `current_timestamp_ns` | fn | — | function |
| `cutover_namespace_migration` | fn | — | function |
| `dir_tools::BackupManifest` | struct | frozen | fixed value struct (5 pub fields) |
| `dir_tools::BackupOptions` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `dir_tools::DirFinding` | struct | frozen | fixed value struct (3 pub fields) |
| `dir_tools::DropPreparedOptions` | struct | frozen | config/options struct (1 pub field); construct via `Default`/`new` |
| `dir_tools::DropPreparedReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `dir_tools::ManifestFile` | struct | frozen | fixed value struct (3 pub fields) |
| `dir_tools::NamedViewReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `dir_tools::PartitionBackup` | struct | frozen | fixed value struct (9 pub fields) |
| `dir_tools::PartitionKind` | enum | frozen | fixed enum (2 variants) |
| `dir_tools::PartitionVerifyReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (4 pub fields) |
| `dir_tools::ReplicaVerifyReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (4 pub fields) |
| `dir_tools::RestoreReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `dir_tools::VerifyOptions` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `dir_tools::VerifyReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `dir_tools::backup_dir` | fn | — | function |
| `dir_tools::drop_prepared_above_gap` | fn | — | function |
| `dir_tools::restore_dir` | fn | — | function |
| `dir_tools::verify_dir` | fn | — | function |
| `draw_routing_seed` | fn | — | function |
| `draw_run_nonce` | fn | — | function |
| `draw_run_nonce_from` | fn | — | function |
| `drop_runtime_namespace` | fn | — | function |
| `export_runtime_namespace` | fn | — | function |
| `finish_post_import_migration` | fn | — | function |
| `fleet::FLEET_BLOCK_MAGIC` | const | — | constant |
| `fleet::FLEET_BLOCK_NAME` | const | — | constant |
| `fleet::FLEET_BLOCK_TWIN_NAME` | const | — | constant |
| `fleet::FLEET_BLOCK_VERSION` | const | — | constant |
| `fleet::FLEET_HINTS_MAGIC` | const | — | constant |
| `fleet::FLEET_HINTS_NAME` | const | — | constant |
| `fleet::FLEET_HINTS_VERSION` | const | — | constant |
| `fleet::MAX_ADDR_BYTES` | const | — | constant |
| `fleet::MAX_FLEET_BLOCK_BYTES` | const | — | constant |
| `fleet::MAX_FLEET_HINTS_BYTES` | const | — | constant |
| `fleet::MAX_FLEET_PARTITIONS` | const | — | constant |
| `fleet::MAX_FORMATION_MEMBERS` | const | — | constant |
| `fleet::MAX_HINT_NODES` | const | — | constant |
| `fleet::decode_fleet_hints` | fn | — | function |
| `fleet::encode_fleet_hints` | fn | — | function |
| `fleet::format_fleet_block` | fn | — | function |
| `fleet::load_fleet_hints` | fn | — | function |
| `fleet::open_fleet_block` | fn | — | function |
| `fleet::save_fleet_hints` | fn | — | function |
| `fleet::seed_placement_table` | fn | — | function |
| `fleet::write_fleet_block` | fn | — | function |
| `format_rfc3339_utc_micros` | fn | — | function |
| `freeze_runtime_namespace` | fn | — | function |
| `gossip::DEFAULT_HINT_FLUSH_INTERVAL_NS` | const | — | constant |
| `gossip::DEFAULT_MAX_NODES` | const | — | constant |
| `gossip::DEFAULT_PUSH_MAX_PAYLOAD_BYTES` | const | — | constant |
| `gossip::DEFAULT_TABLE_INTERVAL_NS` | const | — | constant |
| `gossip::build_unheld_refusal` | fn | — | function |
| `import_runtime_namespace` | fn | — | function |
| `migrate_namespace` | fn | — | function |
| `migrate_runtime_namespace` | fn | — | function |
| `namespace_for_tenant` | fn | — | function |
| `rdma::AcceptFrame` | struct | frozen | fixed value struct (8 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::AskWord` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::AtomicCounters` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::BACKOFF_INITIAL` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::BACKOFF_MAX` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::BACKOFF_RESET_UPTIME` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Backoff` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::BatchDelivery` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::CREDIT_STALL_TIMEOUT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Cause` | enum | frozen | fixed enum (34 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ClassLimits` | struct | frozen | config/options struct (9 pub fields); construct via `Default`/`new`; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ClassQueues` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::CloseResult` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ControlError` | enum | frozen | error enum (16 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ControlFrame` | enum | frozen | fixed enum (7 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::DEFAULT_POLL` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Decoded` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::DeviceRejected` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::DirectLanePoster` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::DirectPostOutcome` | enum | frozen | fixed enum (4 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Direction` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Entropy` | enum | frozen | fixed enum (2 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::GUARD_PING_PAYLOAD_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::GUARD_SAMPLES` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::GuardMeasurement` | struct | frozen | fixed value struct (6 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::HANDOVER_BOUND` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::HandoverState` | enum | frozen | fixed enum (6 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::InboundWrap` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::KIND_RDMA` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::KIND_VERSION` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::KeyParams` | struct | frozen | fixed value struct (10 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::LaneEndpoint` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::NoReason` | enum | frozen | fixed enum (10 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Node` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::NodeConfig` | struct | frozen | config/options struct (21 pub fields); construct via `Default`/`new`; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::OfferFrame` | struct | frozen | fixed value struct (9 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PROBE_PAYLOAD_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PeerGates` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PeerSender` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PeerShared` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PeerState` | enum | frozen | fixed enum (5 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PeerStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::PendingFragment` | struct | frozen | fixed value struct (2 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ProbePayload` | struct | frozen | fixed value struct (5 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::QueuedMessage` | struct | frozen | fixed value struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::REPEAT_INTERVAL` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::RdmaCounters` | struct | non_exhaustive | `#[non_exhaustive]` struct (28 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::RdmaKeys` | trait | — | trait (2 required, 0 default); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::RdmaStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::ResendError` | enum | frozen | error enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::SETUP_TIMEOUT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Sealing` | enum | frozen | fixed enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::SelectedDevice` | struct | frozen | fixed value struct (7 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::SessionHandle` | struct | private-constructor | constructor-built (12 pub fields, 16 private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::SessionSpec` | struct | frozen | fixed value struct (15 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::SessionState` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::TcpWriteBatch` | struct | frozen | fixed value struct (4 pub fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Transport` | enum | frozen | fixed enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::WaitPolicy` | enum | frozen | fixed enum (3 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::Wake` | struct | opaque | opaque struct (private fields); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::WireItem` | enum | frozen | fixed enum (5 variants); `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::arm_and_wait` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::choose_timeout` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::class_of` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::ACCEPT_BODY_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::DOWN_BODY_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::DOWN_FLAG_UNKNOWN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::MAX_PING_PAYLOAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::NODE_FRAME` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::NODE_HEAD` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::NO_BODY_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::OFFER_BODY_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::PARTITION_AT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::PING_FIXED_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::PONG_FIXED_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::PSN_MASK` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_ACCEPT` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_DOWN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_NO` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_OFFER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_PING` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_PONG` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SUB_SWITCH` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::control::SWITCH_BODY_LEN` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::drain_async_events` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::encode_tcp_message` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::evaluate_guard` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::local_sealing` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::message_lane` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::message_partition` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::parse_tcp_wire` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::run_guarded` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::select::MAX_TIMEOUT_CODE` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::select::MIN_TIMEOUT_CODE` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::select::percentile_sorted` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::select_device` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::session::DEFAULT_GATHER` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::session::DEFAULT_MAX_MESSAGE` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::session::POLL_BATCH` | const | — | constant; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::session::TcpCloseHook` | type | — | type alias; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `rdma::timeout_worst_case_ns` | fn | — | function; `cfg(all(target_os = "linux", target_env = "gnu"))` |
| `redact_bearer_principal` | fn | — | function |
| `redact_blob_kind` | fn | — | function |
| `redact_secret` | fn | — | function |
| `restore_dir_from_worm_archive` | fn | — | function |
| `rollback_post_import_migration` | fn | — | function |
| `stamp_now` | fn | — | function; `cfg(feature = "latency-breakdown")` |
| `transfer::DEFAULT_DEVICE_RATE_BPS` | const | — | constant |
| `transfer::DEFAULT_LINK_RATE_BPS` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_PIECE_BYTES` | const | — | constant |
| `transfer::cluster_store_position` | fn | — | function |
| `transfer::decode_store_position` | fn | — | function |
| `transfer::encode_store_position` | fn | — | function |
| `transfer::report_to_store_position` | fn | — | function |
| `transfer::store_position_to_report` | fn | — | function |
| `transfer::store_reads` | fn | — | function |
| `unfreeze_runtime_namespace` | fn | — | function |
| `view_tools::CheckLogOutcome` | enum | frozen | fixed enum (4 variants) |
| `view_tools::LogKind` | enum | frozen | fixed enum (3 variants) |
| `view_tools::LogSource` | struct | frozen | fixed value struct (4 pub fields) |
| `view_tools::LogSummary` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `view_tools::ManifestSummary` | struct | non_exhaustive | `#[non_exhaustive]` struct (12 pub fields) |
| `view_tools::PathStatus` | struct | frozen | fixed value struct (4 pub fields) |
| `view_tools::RestoreSource` | enum | frozen | fixed enum (3 variants) |
| `view_tools::ViewBackupOptions` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `view_tools::ViewBackupOutcome` | struct | frozen | fixed value struct (3 pub fields) |
| `view_tools::ViewCheckOptions` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `view_tools::ViewCheckOutcome` | struct | frozen | fixed value struct (5 pub fields) |
| `view_tools::ViewConfigOverrides` | struct | frozen | config/options struct (11 pub fields); construct via `Default`/`new` |
| `view_tools::ViewPutRunOptions` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `view_tools::ViewRebuildOptions` | struct | frozen | config/options struct (1 pub field); construct via `Default`/`new` |
| `view_tools::ViewRebuildOutcome` | struct | frozen | fixed value struct (4 pub fields) |
| `view_tools::ViewRestoreOptions` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `view_tools::ViewStatusOptions` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `view_tools::ViewStatusReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (12 pub fields) |
| `view_tools::ViewToolError` | enum | frozen | error enum (4 variants) |
| `view_tools::view_backup` | fn | — | function |
| `view_tools::view_check` | fn | — | function |
| `view_tools::view_put_run` | fn | — | function |
| `view_tools::view_rebuild` | fn | — | function |
| `view_tools::view_restore` | fn | — | function |
| `view_tools::view_status` | fn | — | function |
| `wal_delta_from_envelope` | fn | — | function |

## `zero-rs-seal`

Source root: `ext/seal/src/lib.rs` (87 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AadContext` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `Algorithm` | enum | frozen | fixed enum (2 variants) |
| `ContextError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `CounterNonces` | struct | opaque | opaque struct (private fields) |
| `DEFAULT_MAX_BLOCK_SEALS_PER_GEN` | const | — | constant |
| `DURABLE_SALT_FILE` | const | — | constant |
| `DURABLE_SALT_MAGIC` | const | — | constant |
| `DirSaltStore` | struct | opaque | opaque struct (private fields) |
| `ERASED_MARKER_LEN` | const | — | constant |
| `ERASED_MARKER_MAGIC` | const | — | constant |
| `ERASED_MARKER_V2_LEN` | const | — | constant |
| `ERASED_MARKER_VERSION` | const | — | constant |
| `ERASED_MARKER_VERSION_V2` | const | — | constant |
| `FactRole` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `GuardError` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `Header` | struct | frozen | fixed value struct (3 pub fields) |
| `InMemorySaltStore` | struct | opaque | opaque struct (private fields) |
| `KeyChoice` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `KeyError` | enum | frozen | error enum (5 variants) |
| `KeyLookup` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `KeyRef` | struct | opaque | opaque struct (private fields) |
| `KeyRing` | struct | opaque | opaque struct (private fields) |
| `KeyRingEraseStore` | struct | opaque | opaque struct (private fields) |
| `KeyRingPayloadDecryptor` | struct | opaque | opaque struct (private fields) |
| `KeyState` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `KeyStore` | trait | — | trait (2 required, 1 default) |
| `Kind` | enum | frozen | fixed enum (3 variants) |
| `MULTI_SCOPE_KEY_LEN` | const | — | constant |
| `MultiScopeKeyError` | enum | non_exhaustive | `#[non_exhaustive]` enum (9 variants) |
| `MultiScopeKeyRing` | struct | opaque | opaque struct (private fields) |
| `MultiScopeReadError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `MultiScopeSealed` | struct | opaque | opaque struct (private fields) |
| `MultiScopeValueCompactor` | struct | opaque | opaque struct (private fields) |
| `NONCE_LEN` | const | — | constant |
| `NoSaltResolver` | struct | unit | unit struct |
| `NonceSource` | trait | — | trait (1 required, 0 default) |
| `OpenError` | enum | frozen | error enum (4 variants) |
| `OpenV2Error` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `OpenedRecord` | struct | frozen | fixed value struct (3 pub fields) |
| `OpeningSink` | struct | opaque | opaque struct (private fields) |
| `RECORD_HEADER_LEN` | const | — | constant |
| `RECORD_NONCE_LEN` | const | — | constant |
| `RECORD_OVERHEAD` | const | — | constant |
| `RECORD_TAG_LEN` | const | — | constant |
| `RecordInspection` | enum | frozen | fixed enum (2 variants) |
| `References` | struct | opaque | opaque struct (private fields) |
| `RetireError` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `SUB_SALT_LEN` | const | — | constant |
| `SaltLookup` | enum | frozen | fixed enum (3 variants) |
| `SaltResolver` | trait | — | trait (1 required, 0 default) |
| `SealError` | enum | frozen | error enum (2 variants) |
| `SealKey` | struct | opaque | opaque struct (private fields) |
| `SealMode` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `SealOpenError` | enum | non_exhaustive | `#[non_exhaustive]` enum (10 variants) |
| `SealV2Error` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `Sealed` | struct | opaque | opaque struct (private fields) |
| `SealedFact` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `SeedError` | struct | unit | unit struct |
| `Tombstone` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `TombstoneError` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `WalReplayReport` | struct | frozen | stats/report struct (3 pub fields); read via field access |
| `WalSealedEntry` | struct | frozen | fixed value struct (3 pub fields) |
| `decode_erased_marker` | fn | — | function |
| `encode_erased_marker` | fn | — | function |
| `envelope::DOMAIN_FACT_V2` | const | — | constant |
| `envelope::DOMAIN_FACT_V3` | const | — | constant |
| `envelope::DOMAIN_REPLY_V2` | const | — | constant |
| `envelope::DOMAIN_REPLY_V3` | const | — | constant |
| `envelope::DOMAIN_SNAP_V2` | const | — | constant |
| `envelope::DOMAIN_SNAP_V3` | const | — | constant |
| `envelope::HEADER_LEN` | const | — | constant |
| `envelope::OVERHEAD` | const | — | constant |
| `envelope::TAG_LEN` | const | — | constant |
| `envelope::VERSION` | const | — | constant |
| `envelope::VERSION_V2` | const | — | constant |
| `envelope::VERSION_V3` | const | — | constant |
| `envelope::encode_aad_v2` | fn | — | function |
| `envelope::encode_aad_v3` | fn | — | function |
| `envelope::header` | fn | — | function |
| `envelope::key_id` | fn | — | function |
| `envelope::key_id_any` | fn | — | function |
| `envelope::open` | fn | — | function |
| `envelope::open_snapshot_with_context` | fn | — | function |
| `envelope::open_v2` | fn | — | function |
| `envelope::open_v3` | fn | — | function |
| `envelope::open_with_context` | fn | — | function |
| `envelope::seal` | fn | — | function |
| `envelope::seal_snapshot_v2` | fn | — | function |
| `envelope::seal_v2` | fn | — | function |
| `envelope::seal_v2_with_key` | fn | — | function |
| `envelope::seal_v3` | fn | — | function |
| `envelope::seal_v3_with_key` | fn | — | function |
| `is_erased_marker` | fn | — | function |
| `keys::KEY_LEN` | const | — | constant |
| `keys::MAX_KEYS` | const | — | constant |
| `scope::choose_fact_key` | fn | — | function |
| `scope::reject_self_destroying_key` | fn | — | function |
| `scope::reject_self_destroying_placement` | fn | — | function |

## `zero-rs-server`

Source root: `crates/server/src/lib.rs` (30 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AdminToken` | struct | opaque | opaque struct (private fields) |
| `Applied` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `ChangeError` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `EdgeFailure` | enum | frozen | fixed enum (2 variants) |
| `EdgeIngressShedder` | struct | opaque | opaque struct (private fields) |
| `EdgeIoOffloadStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `EdgeStats` | struct | frozen | stats/report struct (16 pub fields); read via field access |
| `Listener` | struct | frozen | fixed value struct (2 pub fields) |
| `OVERLOADED_DETAIL` | const | — | constant |
| `OVERLOADED_JSON_BODY` | const | — | constant |
| `PRIMARY_WAIT` | const | — | constant |
| `PeerTls` | struct | opaque | opaque struct (private fields) |
| `Protocol` | enum | frozen | fixed enum (7 variants) |
| `ProtocolStats` | struct | frozen | stats/report struct (3 pub fields); read via field access |
| `ResidentStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (13 pub fields) |
| `Server` | struct | opaque | opaque struct (private fields) |
| `ServerBuilder` | struct | opaque | opaque struct (private fields) |
| `ServerConfig` | struct | frozen | config/options struct (56 pub fields); construct via `Default`/`new` |
| `ServerError` | enum | frozen | error enum (4 variants) |
| `ServerHealth` | struct | frozen | fixed value struct (4 pub fields) |
| `TcpKeepalive` | struct | frozen | fixed value struct (3 pub fields) |
| `TlsLinks` | struct | opaque | opaque struct (private fields) |
| `TlsSettings` | struct | private-constructor | constructor-built (2 pub fields, 5 private fields) |
| `format_overloaded_http_response` | fn | — | function |
| `format_overloaded_ws_close` | fn | — | function |
| `on_primary` | fn | — | function |
| `overloaded_http_response` | fn | — | function |
| `overloaded_refusal` | fn | — | function |
| `write_overloaded_http_response` | fn | — | function |
| `write_overloaded_ws_close` | fn | — | function |

## `zero-rs-sim`

Source root: `crates/sim/src/lib.rs` (69 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BlobChunkDamage` | enum | frozen | fixed enum (3 variants) |
| `BlobWorldConfig` | struct | frozen | config/options struct (19 pub fields); construct via `Default`/`new` |
| `CLUSTER_BLOB_DIR` | const | — | constant |
| `CLUSTER_LOG_DIR` | const | — | constant |
| `CLUSTER_META_DIR` | const | — | constant |
| `CLUSTER_SNAP_DIR` | const | — | constant |
| `Checked` | struct | frozen | fixed value struct (7 pub fields) |
| `ClusterConfig` | struct | frozen | config/options struct (21 pub fields); construct via `Default`/`new` |
| `ClusterFailure` | struct | frozen | fixed value struct (4 pub fields) |
| `ClusterPlan` | struct | frozen | fixed value struct (28 pub fields) |
| `ClusterReport` | struct | frozen | stats/report struct (73 pub fields); read via field access |
| `ClusterRule` | enum | non_exhaustive | `#[non_exhaustive]` enum (34 variants) |
| `ClusterViolation` | struct | frozen | fixed value struct (2 pub fields) |
| `ClusterWorld` | struct | opaque | opaque struct (private fields) |
| `Delivered` | struct | frozen | fixed value struct (5 pub fields) |
| `DriverStats` | struct | frozen | stats/report struct (4 pub fields); read via field access |
| `Failure` | struct | frozen | fixed value struct (4 pub fields) |
| `Followers` | struct | opaque | opaque struct (private fields) |
| `LOG_DIR` | const | — | constant |
| `LogStore` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `NetFaults` | struct | frozen | fixed value struct (5 pub fields) |
| `NetStats` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `OracleStats` | struct | frozen | stats/report struct (9 pub fields); read via field access |
| `Plan` | struct | frozen | fixed value struct (14 pub fields) |
| `ReaderSteps` | struct | frozen | fixed value struct (8 pub fields) |
| `Recovery` | struct | frozen | fixed value struct (5 pub fields) |
| `ReplicaStore` | struct | opaque | opaque struct (private fields) |
| `Report` | struct | frozen | stats/report struct (7 pub fields); read via field access |
| `Rule` | enum | frozen | fixed enum (10 variants) |
| `SIM_CLUSTER` | const | — | constant |
| `SINK_DIR` | const | — | constant |
| `SNAP_DIR` | const | — | constant |
| `ServedCounts` | struct | frozen | fixed value struct (20 pub fields) |
| `ShippedClusterConfig` | struct | frozen | config/options struct (13 pub fields); construct via `new`/`calm` |
| `ShippedClusterPlan` | struct | frozen | fixed value struct (11 pub fields) |
| `ShippedClusterReport` | struct | frozen | stats/report struct (24 pub fields); read via field access |
| `ShippedClusterWorld` | struct | opaque | opaque struct (private fields) |
| `SimConfig` | struct | frozen | config/options struct (12 pub fields); construct via `Default`/`new` |
| `SimError` | enum | frozen | error enum (6 variants) |
| `SimNet` | struct | opaque | opaque struct (private fields) |
| `SnapshotFiles` | struct | opaque | opaque struct (private fields) |
| `VIEW_DIR` | const | — | constant |
| `Violation` | struct | frozen | fixed value struct (2 pub fields) |
| `Workload` | trait | — | trait (1 required, 2 default) |
| `World` | struct | opaque | opaque struct (private fields) |
| `WorldStats` | struct | frozen | stats/report struct (16 pub fields); read via field access |
| `drive` | fn | — | function |
| `fleet::DEFAULT_MAX_MOVES` | const | — | constant |
| `fleet::DEFAULT_TABLE_INTERVAL` | const | — | constant |
| `fleet::FLEET_CLUSTER` | const | — | constant |
| `fleet::FleetConfig` | struct | frozen | config/options struct (13 pub fields); construct via `Default`/`new` |
| `fleet::FleetDefect` | enum | non_exhaustive | `#[non_exhaustive]` enum (12 variants) |
| `fleet::FleetFailure` | struct | frozen | fixed value struct (3 pub fields) |
| `fleet::FleetPlan` | struct | frozen | fixed value struct (16 pub fields) |
| `fleet::FleetReport` | struct | frozen | stats/report struct (33 pub fields); read via field access |
| `fleet::FleetRule` | enum | non_exhaustive | `#[non_exhaustive]` enum (9 variants) |
| `fleet::FleetViolation` | struct | frozen | fixed value struct (4 pub fields) |
| `fleet::FleetWorld` | struct | opaque | opaque struct (private fields) |
| `fleet::RouteProbeResult` | struct | frozen | fixed value struct (4 pub fields) |
| `fleet::WrongEntryKind` | enum | frozen | fixed enum (5 variants) |
| `fleet::run_fleet` | fn | — | function |
| `linear::Op` | struct | frozen | fixed value struct (3 pub fields) |
| `linear::OpKind` | enum | frozen | fixed enum (2 variants) |
| `linear::check_linearizable` | fn | — | function |
| `run` | fn | — | function |
| `run_cluster` | fn | — | function |
| `run_served` | fn | — | function |
| `run_served_with_followers` | fn | — | function |
| `run_shipped_blobs` | fn | — | function |
| `run_shipped_cluster` | fn | — | function |

## `zero-rs-sinks`

Source root: `ext/sinks/src/lib.rs` (13 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `JsonlConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `JsonlSink` | struct | opaque | opaque struct (private fields) |
| `MemoryHandle` | struct | opaque | opaque struct (private fields) |
| `MemorySink` | struct | opaque | opaque struct (private fields) |
| `Record` | struct | frozen | fixed value struct (5 pub fields) |
| `Shared` | struct | opaque | opaque struct (private fields) |
| `jsonl::DEFAULT_MAX_FILE_BYTES` | const | — | constant |
| `jsonl::DEFAULT_MAX_PARTITIONS` | const | — | constant |
| `jsonl::DEFAULT_NAME` | const | — | constant |
| `jsonl::MAX_NAME_LEN` | const | — | constant |
| `jsonl::MAX_PARTITIONS` | const | — | constant |
| `memory::DEFAULT_MAX_RECORDS` | const | — | constant |
| `memory::MAX_PARTITIONS` | const | — | constant |

## `zero-rs-smtp`

Source root: `protocols/smtp/src/lib.rs` (6 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `AUTH_NAME` | const | — | constant |
| `COMMAND_NAME` | const | — | constant |
| `ENVELOPE_NAME` | const | — | constant |
| `SmtpCarrier` | struct | opaque | opaque struct (private fields) |
| `SmtpConfig` | struct | frozen | config/options struct (14 pub fields); construct via `Default`/`new` |
| `idem_input` | fn | — | function |

## `zero-rs-state`

Source root: `crates/state/src/lib.rs` (559 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BatchCompactionReport` | struct | frozen | stats/report struct (2 pub fields); read via field access |
| `Behind` | struct | frozen | fixed value struct (1 pub field) |
| `BlockContext` | struct | frozen | fixed value struct (3 pub fields) |
| `BlockScope` | struct | frozen | fixed value struct (2 pub fields) |
| `BlockSealError` | enum | non_exhaustive | `#[non_exhaustive]` enum (8 variants) |
| `BlockSealHeader` | struct | frozen | fixed value struct (4 pub fields) |
| `BlockSealer` | trait | — | trait (4 required, 1 default) |
| `CountingBloomFilter` | struct | opaque | opaque struct (private fields) |
| `DEFAULT_BLOOM_PARTITIONS` | const | — | constant |
| `DEFAULT_BLOOM_SLICE_COUNTERS` | const | — | constant |
| `DEFAULT_EXPORT_PAGE_BYTES` | const | — | constant |
| `DEFAULT_IDEM_MAX_REPLY_BYTES` | const | — | constant |
| `DEFAULT_IDEM_PURGE_BATCH` | const | — | constant |
| `DEFAULT_IDEM_RAM_CAPACITY` | const | — | constant |
| `DEFAULT_IDEM_RAM_MAX_BYTES` | const | — | constant |
| `DEFAULT_IDEM_TTL_MS` | const | — | constant |
| `DEFAULT_IMPORT_BATCH_BYTES` | const | — | constant |
| `DEFAULT_IMPORT_BATCH_ENTRIES` | const | — | constant |
| `DEFAULT_MAX_PREFETCH_ENTRIES` | const | — | constant |
| `DEFAULT_PREFETCH_WINDOW_MS` | const | — | constant |
| `DEFAULT_TIMER_BUDGET_US` | const | — | constant |
| `DEFAULT_TIMER_PURGE_BATCH` | const | — | constant |
| `DEVICE_RATE_ASSUMED` | const | — | constant |
| `DecryptingBlocks` | struct | opaque | opaque struct (private fields) |
| `DiskStore` | struct | opaque | opaque struct (private fields) |
| `DiskStoreConfig` | struct | frozen | config/options struct (18 pub fields); construct via `Default`/`new` |
| `DiskStoreSealing` | struct | opaque | opaque struct (private fields) |
| `DiskTimerWheel` | struct | opaque | opaque struct (private fields) |
| `DiskVersion` | struct | opaque | opaque struct (private fields) |
| `DrainReport` | struct | frozen | stats/report struct (4 pub fields); read via field access |
| `DropNamespaceReport` | struct | frozen | stats/report struct (6 pub fields); read via field access |
| `DroppedNamespaces` | struct | opaque | opaque struct (private fields) |
| `Estimate` | struct | frozen | fixed value struct (2 pub fields) |
| `Expired` | struct | frozen | fixed value struct (3 pub fields) |
| `ExpiredReason` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `FORMAT_VERSION` | const | — | constant |
| `FileId` | struct | opaque | opaque struct (private fields) |
| `FormatError` | enum | non_exhaustive | `#[non_exhaustive]` enum (7 variants) |
| `IDEM_EXP_END` | const | — | constant |
| `IDEM_EXP_KEY_LEN` | const | — | constant |
| `IDEM_EXP_PREFIX` | const | — | constant |
| `IDEM_KEY_LEN` | const | — | constant |
| `IDEM_KEY_PREFIX` | const | — | constant |
| `IDEM_TABLE_ID` | const | — | constant |
| `IDX_KEY_PREFIX` | const | — | constant |
| `IdemHit` | struct | frozen | fixed value struct (4 pub fields) |
| `IdemRecord` | struct | frozen | fixed value struct (5 pub fields) |
| `LOG_ROOM_FACTOR` | const | — | constant |
| `MemStore` | struct | opaque | opaque struct (private fields) |
| `NS_DATA_HEADER_LEN` | const | — | constant |
| `NS_DATA_PREFIX` | const | — | constant |
| `NS_IMPORT_MARKER_END` | const | — | constant |
| `NS_IMPORT_MARKER_LEN` | const | — | constant |
| `NS_IMPORT_MARKER_PREFIX` | const | — | constant |
| `NS_INDEX_HEADER_LEN` | const | — | constant |
| `NamespaceBatchImporter` | struct | opaque | opaque struct (private fields) |
| `NamespaceCompactionReport` | struct | frozen | stats/report struct (6 pub fields); read via field access |
| `NamespaceExportConfig` | struct | frozen | config/options struct (8 pub fields); construct via `Default`/`new` |
| `NamespaceImportOptions` | struct | frozen | public-field struct |
| `NamespaceImportReport` | struct | frozen | stats/report struct (10 pub fields); read via field access |
| `NamespaceMigrationError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (14 variants) |
| `NamespaceSnapshot` | struct | frozen | fixed value struct (2 pub fields) |
| `NamespaceSnapshotChunk` | enum | frozen | fixed enum (5 variants) |
| `NamespaceSnapshotHeader` | struct | frozen | fixed value struct (8 pub fields) |
| `Page` | struct | opaque | opaque struct (private fields) |
| `Parity` | enum | frozen | fixed enum (2 variants) |
| `PrefixCursor` | struct | opaque | opaque struct (private fields) |
| `PrefixKey` | struct | opaque | opaque struct (private fields) |
| `PrefixMemEntry` | enum | frozen | fixed enum (2 variants) |
| `PrefixMemTable` | struct | opaque | opaque struct (private fields) |
| `PrefixScan` | struct | opaque | opaque struct (private fields) |
| `PrefixScratch` | struct | opaque | opaque struct (private fields) |
| `ReadError` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `Reader` | struct | opaque | opaque struct (private fields) |
| `ReaderSettings` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `ReaderStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (11 pub fields) |
| `Readers` | struct | opaque | opaque struct (private fields) |
| `SEALED_BLOCK_OVERHEAD` | const | — | constant |
| `ScopeCompactionJob` | struct | frozen | fixed value struct (3 pub fields) |
| `SealedBlocks` | struct | opaque | opaque struct (private fields) |
| `SealedCompactionOptions` | struct | frozen | config/options struct (1 pub field); construct via `Default`/`new` |
| `SealedCompactionOutcome` | struct | frozen | fixed value struct (7 pub fields) |
| `SealedCursor` | struct | opaque | opaque struct (private fields) |
| `SealedNamespaceCompactionReport` | struct | frozen | stats/report struct (5 pub fields); read via field access |
| `SealedReclaimReport` | struct | frozen | stats/report struct (5 pub fields); read via field access |
| `SealedRun` | struct | opaque | opaque struct (private fields) |
| `SealedRunError` | enum | non_exhaustive | `#[non_exhaustive]` enum (4 variants) |
| `SealedRunImage` | struct | frozen | fixed value struct (7 pub fields) |
| `SetAside` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `Settings` | struct | frozen | config/options struct (8 pub fields); construct via `Default`/`new` |
| `Snapshot` | trait | — | trait (7 required, 1 default) |
| `TIMER_ID_INDEX_LEN` | const | — | constant |
| `TIMER_ID_INDEX_PREFIX` | const | — | constant |
| `TIMER_KEY_END` | const | — | constant |
| `TIMER_KEY_LEN` | const | — | constant |
| `TIMER_KEY_PREFIX` | const | — | constant |
| `TIMER_TABLE_ID` | const | — | constant |
| `TableSettings` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `TablesVersion` | struct | opaque | opaque struct (private fields) |
| `TimerBudgetConfig` | struct | frozen | config/options struct (2 pub fields); construct via `Default`/`new` |
| `TimerRecord` | struct | frozen | fixed value struct (5 pub fields) |
| `TimerWheelConfig` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `TtlIdemConfig` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `TtlIdemStats` | struct | frozen | stats/report struct (8 pub fields); read via field access |
| `TtlIdempotencyStore` | struct | opaque | opaque struct (private fields) |
| `ValueCompaction` | enum | frozen | fixed enum (3 variants) |
| `ValueCompactionHook` | trait | — | trait (1 required, 1 default) |
| `Version` | struct | opaque | opaque struct (private fields) |
| `View` | struct | opaque | opaque struct (private fields) |
| `WalDeltaEntry` | struct | frozen | fixed value struct (7 pub fields) |
| `WalDeltaOp` | enum | frozen | fixed enum (6 variants) |
| `Watch` | struct | opaque | opaque struct (private fields) |
| `block::BlockKind` | enum | frozen | fixed enum (8 variants) |
| `block::DataBlock` | struct | opaque | opaque struct (private fields) |
| `block::DataBlockBuilder` | struct | opaque | opaque struct (private fields) |
| `block::ENTRY_HEADER` | const | — | constant |
| `block::Entry` | struct | frozen | fixed value struct (3 pub fields) |
| `block::HEADER` | const | — | constant |
| `block::Header` | struct | frozen | fixed value struct (4 pub fields) |
| `block::LARGE_HEADER` | const | — | constant |
| `block::LargeEntry` | struct | frozen | fixed value struct (3 pub fields) |
| `block::Op` | enum | frozen | fixed enum (3 variants) |
| `block::RangeBlock` | struct | opaque | opaque struct (private fields) |
| `block::RangeBlockBuilder` | struct | opaque | opaque struct (private fields) |
| `block::TRAILER` | const | — | constant |
| `block::body_len` | fn | — | function |
| `block::check` | fn | — | function |
| `block::fits_a_block` | fn | — | function |
| `block::large_blocks` | fn | — | function |
| `block::large_key` | fn | — | function |
| `block::read_large` | fn | — | function |
| `block::seal` | fn | — | function |
| `block::trailer_crc` | fn | — | function |
| `block::write_large` | fn | — | function |
| `cache::BlockCache` | struct | opaque | opaque struct (private fields) |
| `cache::CacheStats` | struct | frozen | stats/report struct (11 pub fields); read via field access |
| `cache::Class` | enum | frozen | fixed enum (2 variants) |
| `cache::DEFAULT_LEAST` | const | — | constant |
| `cache::NotPinned` | struct | frozen | fixed value struct (3 pub fields) |
| `cache::declared_by` | fn | — | function |
| `cache::default_limit` | fn | — | function |
| `check_log_room` | fn | — | function |
| `checkpoint::CheckpointError` | enum | frozen | error enum (4 variants) |
| `checkpoint::CheckpointListing` | struct | frozen | fixed value struct (3 pub fields) |
| `checkpoint::CheckpointManager` | struct | opaque | opaque struct (private fields) |
| `checkpoint::CountedSealOutcome` | struct | frozen | fixed value struct (7 pub fields) |
| `checkpoint::DEFAULT_FROZEN_MAX` | const | — | constant |
| `checkpoint::DEFAULT_L0_HARD` | const | — | constant |
| `checkpoint::DEFAULT_L0_MAX` | const | — | constant |
| `checkpoint::MAX_CHECKPOINT_FILE_BYTES` | const | — | constant |
| `checkpoint::SEAL_RING_CAP` | const | — | constant |
| `checkpoint::SealCompare` | enum | frozen | fixed enum (3 variants) |
| `checkpoint::SealRing` | struct | opaque | opaque struct (private fields) |
| `checkpoint::check_disk_log_room` | fn | — | function |
| `checkpoint::disk_log_room_factor` | fn | — | function |
| `checkpoint::intent_file_name` | fn | — | function |
| `checkpoint::intent_temp_name` | fn | — | function |
| `checkpoint::list_checkpoints` | fn | — | function |
| `checkpoint::parse_intent_file_name` | fn | — | function |
| `checkpoint::parse_seal_file_name` | fn | — | function |
| `checkpoint::read_intent` | fn | — | function |
| `checkpoint::read_seal` | fn | — | function |
| `checkpoint::remove_stale_temps` | fn | — | function |
| `checkpoint::seal_file_name` | fn | — | function |
| `checkpoint::seal_temp_name` | fn | — | function |
| `checkpoint::write_intent` | fn | — | function |
| `checkpoint::write_seal` | fn | — | function |
| `checkpoint_bound` | fn | — | function |
| `compact_dropping_namespaces` | fn | — | function |
| `compact_scopes_with_set_aside` | fn | — | function |
| `compact_sealed_runs` | fn | — | function |
| `compact_sealed_runs_dropping_namespaces` | fn | — | function |
| `compact_sealed_runs_with` | fn | — | function |
| `compute_snapshot_digest` | fn | — | function |
| `damage::DamageTracker` | struct | opaque | opaque struct (private fields) |
| `damage::FooterReadError` | struct | frozen | fixed value struct (5 pub fields) |
| `damage::GroupedReadOutcome` | struct | frozen | fixed value struct (4 pub fields) |
| `damage::LoaderPool` | struct | opaque | opaque struct (private fields) |
| `damage::MAX_READ_RANGES` | const | — | constant |
| `damage::OpenedFooter` | struct | frozen | fixed value struct (4 pub fields) |
| `damage::PartReadReq` | struct | frozen | fixed value struct (4 pub fields) |
| `damage::RangeDamage` | struct | frozen | fixed value struct (4 pub fields) |
| `damage::RepairContext` | struct | frozen | fixed value struct (6 pub fields) |
| `damage::RepairDisposition` | enum | frozen | fixed enum (3 variants) |
| `damage::handle_damaged_range` | fn | — | function |
| `damage::read_footers_with_own_buffers` | fn | — | function |
| `damage::read_parts_grouped` | fn | — | function |
| `decode_idem_exp_key` | fn | — | function |
| `decode_idem_key` | fn | — | function |
| `decode_ns_data_key` | fn | — | function |
| `decode_ns_import_marker_key` | fn | — | function |
| `decode_ns_index_key` | fn | — | function |
| `decode_ns_internal_key` | fn | — | function |
| `decode_timer_id_key` | fn | — | function |
| `decode_timer_key` | fn | — | function |
| `decode_timer_namespace` | fn | — | function |
| `derive_idem_key_32` | fn | — | function |
| `disk::AdmissionController` | struct | opaque | opaque struct (private fields) |
| `disk::AdmissionDecision` | enum | frozen | fixed enum (2 variants) |
| `disk::DEFAULT_CACHE_SHARDS` | const | — | constant |
| `disk::DEFAULT_LOG_RESERVE_BYTES` | const | — | constant |
| `disk::DEFAULT_PREFETCH_RATE_BPS` | const | — | constant |
| `disk::DiskAccount` | struct | frozen | fixed value struct (4 pub fields) |
| `disk::DiskOpenError` | enum | frozen | error enum (2 variants) |
| `disk::DiskStoreHealth` | struct | frozen | fixed value struct (24 pub fields) |
| `disk::FlushStepOutcome` | struct | frozen | fixed value struct (8 pub fields) |
| `disk::GroupedLookupOutcome` | struct | frozen | fixed value struct (6 pub fields) |
| `disk::MAX_READ_RANGES` | const | — | constant |
| `disk::PieceStepOutcome` | struct | frozen | fixed value struct (6 pub fields) |
| `disk::PinnedPrefetcher` | struct | opaque | opaque struct (private fields) |
| `disk::PrefetchStep` | enum | frozen | fixed enum (3 variants) |
| `disk::RunMetaCache` | struct | opaque | opaque struct (private fields) |
| `disk::SharedCacheTracker` | struct | opaque | opaque struct (private fields) |
| `disk::encode_key` | fn | — | function |
| `disk::settings_for_tables` | fn | — | function |
| `drop_namespace` | fn | — | function |
| `encode_idem_exp_key` | fn | — | function |
| `encode_idem_key` | fn | — | function |
| `encode_ns_data_key` | fn | — | function |
| `encode_ns_data_tombstone_key` | fn | — | function |
| `encode_ns_import_marker_key` | fn | — | function |
| `encode_ns_index_key` | fn | — | function |
| `encode_ns_internal_key` | fn | — | function |
| `encode_timer_id_key` | fn | — | function |
| `encode_timer_key` | fn | — | function |
| `erase::CutOutcome` | struct | frozen | fixed value struct (4 pub fields) |
| `erase::EraseAction` | enum | frozen | fixed enum (3 variants) |
| `erase::KeyRange` | struct | frozen | fixed value struct (2 pub fields) |
| `erase::RangeCursor` | struct | opaque | opaque struct (private fields) |
| `erase::classify_span` | fn | — | function |
| `erase::clip` | fn | — | function |
| `erase::coalesce` | fn | — | function |
| `erase::covers` | fn | — | function |
| `erase::cut_run` | fn | — | function |
| `erase::span_overlaps_any` | fn | — | function |
| `erase::span_wholly_inside` | fn | — | function |
| `erase::spans_overlap` | fn | — | function |
| `erase::subtract` | fn | — | function |
| `erase::validate_range` | fn | — | function |
| `export_namespace_snapshot` | fn | — | function |
| `export_namespace_snapshot_stream` | fn | — | function |
| `export_namespace_snapshot_stream_with_budget` | fn | — | function |
| `filter::FilterPart` | struct | opaque | opaque struct (private fields) |
| `filter::PART_BITS_MAX` | const | — | constant |
| `filter::PART_HEADER` | const | — | constant |
| `filter::bits_for_level` | fn | — | function |
| `filter::key_hash` | fn | — | function |
| `filter::part_capacity` | fn | — | function |
| `filter::probes` | fn | — | function |
| `filter::write_part` | fn | — | function |
| `footer::Counts` | struct | frozen | fixed value struct (7 pub fields) |
| `footer::FIXED` | const | — | constant |
| `footer::Footer` | struct | frozen | fixed value struct (16 pub fields) |
| `footer::MAGIC` | const | — | constant |
| `footer::TableRange` | struct | frozen | fixed value struct (5 pub fields) |
| `footer::footer_hash` | fn | — | function |
| `format::BLOCK_SIZE_DEFAULT` | const | — | constant |
| `format::BLOCK_SIZE_MAX` | const | — | constant |
| `format::BLOCK_SIZE_MIN` | const | — | constant |
| `format::BOUNDARY_BITS` | const | — | constant |
| `format::BOUNDARY_MAX` | const | — | constant |
| `format::COUNTER_LANES_MAX` | const | — | constant |
| `format::FILTER_BITS_MAX` | const | — | constant |
| `format::INDEX_BITS` | const | — | constant |
| `format::INDEX_MAX` | const | — | constant |
| `format::JOB_BITS` | const | — | constant |
| `format::JOB_MAX` | const | — | constant |
| `format::KEY_MAX` | const | — | constant |
| `format::KIND_RECORDS` | const | — | constant |
| `format::PARITY_GROUP` | const | — | constant |
| `format::TIER_RATIO_MAX` | const | — | constant |
| `format::UPPER_LEVEL_BITS` | const | — | constant |
| `format::check_block_size` | fn | — | function |
| `format::table_of` | fn | — | function |
| `idem_table_spec` | fn | — | function |
| `import_namespace_snapshot` | fn | — | function |
| `import_namespace_snapshot_stream` | fn | — | function |
| `index::BlockEntry` | struct | frozen | fixed value struct (4 pub fields) |
| `index::DirEntry` | struct | frozen | fixed value struct (4 pub fields) |
| `index::ENTRY_HEADER` | const | — | constant |
| `index::IndexBlock` | struct | opaque | opaque struct (private fields) |
| `index::IndexBlockBuilder` | struct | opaque | opaque struct (private fields) |
| `index::PartEntry` | struct | frozen | fixed value struct (9 pub fields) |
| `is_namespace_importing` | fn | — | function |
| `ladder::AdoptedFlush` | struct | frozen | fixed value struct (4 pub fields) |
| `ladder::LadderError` | enum | frozen | error enum (4 variants) |
| `ladder::PeerRepairFile` | struct | frozen | fixed value struct (3 pub fields) |
| `ladder::RecoveredCheckpoint` | struct | frozen | fixed value struct (7 pub fields) |
| `ladder::RecoveredStore` | struct | frozen | fixed value struct (8 pub fields) |
| `ladder::RecoveryOptions` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `ladder::RecoveryStep` | enum | frozen | fixed enum (5 variants) |
| `ladder::RunRanges` | type | — | type alias |
| `ladder::adopt_flush_run` | fn | — | function |
| `ladder::recover` | fn | — | function |
| `levels::ActiveMergeView` | struct | frozen | fixed value struct (7 pub fields) |
| `levels::AppendedStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `levels::AppendedWarning` | struct | frozen | fixed value struct (3 pub fields) |
| `levels::CutHint` | struct | frozen | fixed value struct (2 pub fields) |
| `levels::FileMeta` | struct | frozen | fixed value struct (15 pub fields) |
| `levels::FlushResult` | struct | frozen | fixed value struct (4 pub fields) |
| `levels::InstallResult` | struct | frozen | fixed value struct (6 pub fields) |
| `levels::LevelSlot` | enum | frozen | fixed enum (2 variants) |
| `levels::Levels` | struct | opaque | opaque struct (private fields) |
| `levels::LookupOutcome` | struct | frozen | fixed value struct (2 pub fields) |
| `levels::MAX_CUT_HINTS` | const | — | constant |
| `levels::PieceKind` | enum | frozen | fixed enum (2 variants) |
| `levels::PieceOutput` | struct | frozen | fixed value struct (4 pub fields) |
| `levels::PieceStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `levels::PlannedPiece` | struct | frozen | fixed value struct (3 pub fields) |
| `levels::RunGroup` | struct | frozen | fixed value struct (2 pub fields) |
| `levels::RunList` | struct | frozen | fixed value struct (5 pub fields) |
| `levels::RunSource` | trait | — | trait (1 required, 0 default) |
| `levels::ScanRow` | type | — | type alias |
| `levels::TableCancellation` | struct | frozen | fixed value struct (3 pub fields) |
| `levels::remove_seal_before_files` | fn | — | function |
| `listing::DAMAGE_MAGIC` | const | — | constant |
| `listing::DAMAGE_MARK_LEN` | const | — | constant |
| `listing::DEVICE_MAGIC` | const | — | constant |
| `listing::DEVICE_RECORD_LEN` | const | — | constant |
| `listing::DamageCheck` | enum | frozen | fixed enum (6 variants) |
| `listing::DamageMark` | struct | frozen | fixed value struct (3 pub fields) |
| `listing::DeviceRecord` | struct | frozen | fixed value struct (7 pub fields) |
| `listing::FILE_HEADER` | const | — | constant |
| `listing::FILE_MAGIC` | const | — | constant |
| `listing::FILE_VERSION` | const | — | constant |
| `listing::INTENT_MAGIC` | const | — | constant |
| `listing::Intent` | struct | frozen | fixed value struct (8 pub fields) |
| `listing::KnownFile` | struct | frozen | fixed value struct (6 pub fields) |
| `listing::MergeUnderWay` | struct | frozen | fixed value struct (2 pub fields) |
| `listing::Piece` | struct | frozen | fixed value struct (2 pub fields) |
| `listing::RateSource` | enum | frozen | fixed enum (2 variants) |
| `listing::SEAL_HASH_LEN` | const | — | constant |
| `listing::SEAL_MAGIC` | const | — | constant |
| `listing::Seal` | struct | frozen | fixed value struct (4 pub fields) |
| `listing::SealedFile` | struct | frozen | fixed value struct (4 pub fields) |
| `listing::file_bytes` | fn | — | function |
| `listing::read_file` | fn | — | function |
| `listing::seal_hash` | fn | — | function |
| `merge::Adoption` | enum | frozen | fixed enum (3 variants) |
| `merge::BG_RUN_MAX_IN_FLIGHT_BYTES` | const | — | constant |
| `merge::BackgroundMeasure` | struct | opaque | opaque struct (private fields) |
| `merge::BackgroundStep` | enum | frozen | fixed enum (6 variants) |
| `merge::BackgroundStepEnv` | struct | frozen | fixed value struct (5 pub fields) |
| `merge::BoundReason` | enum | frozen | fixed enum (3 variants) |
| `merge::CompleteFn` | type | — | type alias |
| `merge::DAY_HISTORY_NS` | const | — | constant |
| `merge::DEFAULT_MAX_WAIT_SHARE_BPS` | const | — | constant |
| `merge::DEFAULT_MIN_DEVICE_SHARE_BPS` | const | — | constant |
| `merge::DEVICE_RECORD_NAME` | const | — | constant |
| `merge::DeviceActivity` | struct | frozen | fixed value struct (5 pub fields) |
| `merge::DeviceCounters` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `merge::DeviceMeasureMode` | enum | frozen | fixed enum (3 variants) |
| `merge::DeviceRateBindsWarning` | struct | frozen | fixed value struct (3 pub fields) |
| `merge::DeviceRateLowWarning` | struct | frozen | fixed value struct (2 pub fields) |
| `merge::DeviceRateMonitor` | struct | opaque | opaque struct (private fields) |
| `merge::DeviceRecordMissing` | enum | frozen | fixed enum (2 variants) |
| `merge::DeviceScheduler` | struct | opaque | opaque struct (private fields) |
| `merge::DeviceStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (17 pub fields) |
| `merge::DeviceWriteTotals` | struct | frozen | fixed value struct (4 pub fields) |
| `merge::DirRunSource` | struct | opaque | opaque struct (private fields) |
| `merge::ExecuteFn` | type | — | type alias |
| `merge::FULL_RUN_DURATION_MS` | const | — | constant |
| `merge::FULL_RUN_RING_MAX_BYTES` | const | — | constant |
| `merge::FULL_RUN_WINDOW_MS` | const | — | constant |
| `merge::LOWERED_EVAL_INTERVAL_NS` | const | — | constant |
| `merge::LOWERED_HISTORY_NS` | const | — | constant |
| `merge::LOWERED_MIN_WINDOWS` | const | — | constant |
| `merge::LoadedDeviceRecord` | struct | frozen | fixed value struct (2 pub fields) |
| `merge::MEASURE_TEMP_NAME` | const | — | constant |
| `merge::MeasureConfig` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `merge::MergeOptions` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `merge::MergePool` | struct | opaque | opaque struct (private fields) |
| `merge::MergePoolConfig` | struct | frozen | config/options struct (11 pub fields); construct via `Default`/`new` |
| `merge::PACE_CHUNK_BYTES` | const | — | constant |
| `merge::PROVISIONAL_RATE_CAP_BPS` | const | — | constant |
| `merge::Pacer` | struct | opaque | opaque struct (private fields) |
| `merge::PartitionId` | type | — | type alias |
| `merge::PriorityFn` | type | — | type alias |
| `merge::ProvisionalRateBindsWarning` | struct | frozen | fixed value struct (5 pub fields) |
| `merge::QUICK_RUN_DURATION_MS` | const | — | constant |
| `merge::QUICK_RUN_RING_MAX_BYTES` | const | — | constant |
| `merge::QUICK_RUN_WINDOW_MS` | const | — | constant |
| `merge::QUIET_BEFORE_BG_RUN_NS` | const | — | constant |
| `merge::QUIET_LOG_RATE_MAX_BPS` | const | — | constant |
| `merge::RATE_WINDOW_NS` | const | — | constant |
| `merge::RateBindCause` | enum | frozen | fixed enum (2 variants) |
| `merge::RateUpdate` | struct | frozen | fixed value struct (6 pub fields) |
| `merge::RateWindowSample` | struct | frozen | fixed value struct (13 pub fields) |
| `merge::SweepHold` | struct | frozen | fixed value struct (2 pub fields) |
| `merge::ThreadSchedStat` | struct | frozen | fixed value struct (3 pub fields) |
| `merge::ThreadTimeSplit` | struct | frozen | fixed value struct (5 pub fields) |
| `merge::VIEW_HOLD_MAX_NS` | const | — | constant |
| `merge::VIEW_HOLD_SECONDS` | const | — | constant |
| `merge::VIEW_HOLD_WINDOW_NS` | const | — | constant |
| `merge::ViewHold` | struct | opaque | opaque struct (private fields) |
| `merge::WindowVerdict` | enum | frozen | fixed enum (7 variants) |
| `merge::default_merge_threads` | fn | — | function |
| `merge::default_merge_threads_max` | fn | — | function |
| `merge::default_merge_write_rate` | fn | — | function |
| `merge::default_view_pool_bytes` | fn | — | function |
| `merge::effective_device_rate` | fn | — | function |
| `merge::execute_piece` | fn | — | function |
| `merge::execute_piece_with_sealing` | fn | — | function |
| `merge::format_device` | fn | — | function |
| `merge::inspect_adoption` | fn | — | function |
| `merge::load_or_recover_device_record` | fn | — | function |
| `merge::parse_schedstat` | fn | — | function |
| `merge::read_device_record` | fn | — | function |
| `merge::read_thread_schedstat` | fn | — | function; `cfg(not(target_os = "linux"))` |
| `merge::share_cap_across_devices` | fn | — | function |
| `merge::write_device_record` | fn | — | function |
| `ns_data_prefix` | fn | — | function |
| `ns_data_scope_prefix` | fn | — | function |
| `ns_index_prefix` | fn | — | function |
| `parity::Layout` | struct | opaque | opaque struct (private fields) |
| `parity::TRAILER_FIXED` | const | — | constant |
| `parity::Trailer` | struct | frozen | fixed value struct (6 pub fields) |
| `parity::check_written` | fn | — | function |
| `parity::compute` | fn | — | function |
| `parity::find_damage` | fn | — | function |
| `parity::mismatched` | fn | — | function |
| `parity::parity_crc` | fn | — | function |
| `parity::rebuild` | fn | — | function |
| `parity::trailer_blocks` | fn | — | function |
| `parity::write_trailer` | fn | — | function |
| `parity::xor_into` | fn | — | function |
| `reclaim_dropped_sealed_runs` | fn | — | function |
| `rule::BUDGET_MULTIPLIER` | const | — | constant |
| `rule::DEFAULT_FILE_BYTES` | const | — | constant |
| `rule::DEFAULT_PIECE_BYTES` | const | — | constant |
| `rule::DEFAULT_TIER_RATIO` | const | — | constant |
| `rule::FILE_CUT_LIMIT` | const | — | constant |
| `rule::MAX_FILES_PER_PIECE` | const | — | constant |
| `rule::MAX_PIECES_PER_BOUNDARY` | const | — | constant |
| `rule::PieceCut` | struct | frozen | fixed value struct (3 pub fields) |
| `rule::RULE_VERSION` | const | — | constant |
| `rule::boundary_budget` | fn | — | function |
| `rule::check_version` | fn | — | function |
| `rule::cut_next_piece` | fn | — | function |
| `rule::file_cut_bytes` | fn | — | function |
| `rule::level_targets` | fn | — | function |
| `rule::partition_moved_inputs` | fn | — | function |
| `rule::tiered_levels` | fn | — | function |
| `run::Blocks` | trait | — | trait (1 required, 0 default) |
| `run::BuiltRun` | struct | frozen | fixed value struct (4 pub fields) |
| `run::Checked` | struct | frozen | fixed value struct (2 pub fields) |
| `run::Cursor` | struct | opaque | opaque struct (private fields) |
| `run::FileBlocks` | struct | opaque | opaque struct (private fields) |
| `run::Found` | enum | frozen | fixed enum (3 variants) |
| `run::Image` | struct | frozen | fixed value struct (2 pub fields) |
| `run::OwnedEntry` | struct | frozen | fixed value struct (3 pub fields) |
| `run::PART_BLOCKS` | const | — | constant |
| `run::READ_TRIES` | const | — | constant |
| `run::Reads` | enum | frozen | fixed enum (2 variants) |
| `run::Run` | struct | opaque | opaque struct (private fields) |
| `run::RunBuilder` | struct | opaque | opaque struct (private fields) |
| `run::RunError` | enum | frozen | error enum (4 variants) |
| `run::RunSpec` | struct | frozen | fixed value struct (7 pub fields) |
| `run::RunWriter` | struct | opaque | opaque struct (private fields) |
| `run::repair` | fn | — | function |
| `run::write_run_sync` | fn | — | function |
| `scrub::CheckpointKind` | enum | frozen | fixed enum (2 variants) |
| `scrub::CheckpointScrubOutcome` | enum | frozen | fixed enum (2 variants) |
| `scrub::DEFAULT_SCRUB_RATE` | const | — | constant |
| `scrub::PartitionScrubTarget` | struct | frozen | fixed value struct (6 pub fields) |
| `scrub::RunScrubOutcome` | enum | frozen | fixed enum (3 variants) |
| `scrub::ScrubItemOutcome` | enum | frozen | fixed enum (2 variants) |
| `scrub::ScrubMode` | enum | frozen | fixed enum (2 variants) |
| `scrub::ScrubStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (10 pub fields) |
| `scrub::ScrubStep` | enum | frozen | fixed enum (4 variants) |
| `scrub::Scrubber` | struct | opaque | opaque struct (private fields) |
| `scrub::clear_damage_marks` | fn | — | function |
| `scrub::read_damage_marks` | fn | — | function |
| `scrub::scrub_checkpoint` | fn | — | function |
| `scrub::scrub_run` | fn | — | function |
| `scrub::verify_run` | fn | — | function |
| `scrub::write_damage_mark` | fn | — | function |
| `seal_namespace_key_scopes` | fn | — | function |
| `sealed_block::SEALED_BLOCK_MAGIC` | const | — | constant |
| `sealed_block::SEALED_BLOCK_VERSION` | const | — | constant |
| `sealed_block::SEALED_HEADER_LEN` | const | — | constant |
| `sealed_block::SEALED_HEADER_UNFRAMED_LEN` | const | — | constant |
| `sealed_block::SEALED_NONCE_LEN` | const | — | constant |
| `sealed_block::SEALED_RUN_FILE_MAGIC` | const | — | constant |
| `sealed_block::SEALED_TAG_LEN` | const | — | constant |
| `sealed_block::inspect_block_header` | fn | — | function |
| `sealed_block::open_data_block` | fn | — | function |
| `sealed_block::open_index_block` | fn | — | function |
| `sealed_block::seal_data_block` | fn | — | function |
| `sealed_block::seal_index_block` | fn | — | function |
| `timer_table_spec` | fn | — | function |
| `transfer::CL5_MAX_DIVERGENCES` | const | — | constant |
| `transfer::CL5_REPORT_HISTORY_PER_PEER` | const | — | constant |
| `transfer::CL5_SEAL_RING_CAP` | const | — | constant |
| `transfer::ChunkOutcome` | enum | frozen | fixed enum (2 variants) |
| `transfer::Cl5Comparator` | struct | opaque | opaque struct (private fields) |
| `transfer::Cl5Divergence` | struct | frozen | fixed value struct (5 pub fields) |
| `transfer::Cl5Outcome` | enum | frozen | fixed enum (6 variants) |
| `transfer::ConditionReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (16 pub fields) |
| `transfer::DEFAULT_FLOOR_ROUND_WAIT_SECS` | const | — | constant |
| `transfer::DEFAULT_INSTALL_RATE_BPS` | const | — | constant |
| `transfer::DEFAULT_MOVE_WAIT_NS` | const | — | constant |
| `transfer::DEFAULT_REPAIR_MIN_NS` | const | — | constant |
| `transfer::DEFAULT_SWEEP_HOLD_YIELD_MARGIN` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_HOLD_NS` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_MIN_RATE_BPS` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_PIN_MAX_NS` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_QUEUE_TIME_NS` | const | — | constant |
| `transfer::DEFAULT_TRANSFER_WINDOW` | const | — | constant |
| `transfer::DEVICE_CHUNKS_DEFAULT` | const | — | constant |
| `transfer::DEVICE_CHUNKS_SLOW_SHARED` | const | — | constant |
| `transfer::DiskRoomLedger` | struct | opaque | opaque struct (private fields) |
| `transfer::EXEMPTION_NON_SHRINKING_LIMIT` | const | — | constant |
| `transfer::FailingCondition` | enum | frozen | fixed enum (5 variants) |
| `transfer::FileKeySpans` | type | — | type alias |
| `transfer::INCOMING_SUBDIR` | const | — | constant |
| `transfer::InstallCleanup` | enum | frozen | fixed enum (2 variants) |
| `transfer::InstallOutcome` | struct | frozen | fixed value struct (10 pub fields) |
| `transfer::MAX_PROGRESS_FILE_BYTES` | const | — | constant |
| `transfer::MIN_TRANSFER_RATE_BPS` | const | — | constant |
| `transfer::MeterGrant` | enum | frozen | fixed enum (3 variants) |
| `transfer::NON_CONVERGING_ROUND_LIMIT` | const | — | constant |
| `transfer::NowPlan` | enum | frozen | fixed enum (4 variants) |
| `transfer::PROGRESS_FILE_NAME` | const | — | constant |
| `transfer::PROGRESS_MAGIC` | const | — | constant |
| `transfer::PROGRESS_VERSION` | const | — | constant |
| `transfer::PROMOTE_TEMP_SUFFIX` | const | — | constant |
| `transfer::PacingEndReason` | enum | frozen | fixed enum (5 variants) |
| `transfer::PacingOutcome` | struct | frozen | fixed value struct (6 pub fields) |
| `transfer::PacingPlan` | struct | frozen | fixed value struct (6 pub fields) |
| `transfer::PartialFile` | struct | frozen | fixed value struct (2 pub fields) |
| `transfer::PinYieldReason` | enum | frozen | fixed enum (6 variants) |
| `transfer::ReceiverConfig` | struct | frozen | config/options struct (7 pub fields); construct via `Default`/`new` |
| `transfer::ReceiverError` | enum | frozen | error enum (13 variants) |
| `transfer::RoomError` | struct | frozen | fixed value struct (2 pub fields) |
| `transfer::RoomReservation` | trait | — | trait (4 required, 1 default) |
| `transfer::RoundDecision` | enum | frozen | fixed enum (2 variants) |
| `transfer::RoundTracker` | struct | opaque | opaque struct (private fields) |
| `transfer::SHARED_DEVICE_FAST_THRESHOLD_BPS` | const | — | constant |
| `transfer::SegmentKind` | enum | frozen | fixed enum (3 variants) |
| `transfer::SenderConfig` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `transfer::SenderError` | enum | frozen | error enum (10 variants) |
| `transfer::SenderHoldCheck` | struct | frozen | fixed value struct (8 pub fields) |
| `transfer::StorePositionReport` | struct | frozen | stats/report struct (6 pub fields); read via field access |
| `transfer::StreamLayout` | struct | private-constructor | constructor-built (8 pub fields, 3 private fields) |
| `transfer::StreamSegment` | struct | frozen | fixed value struct (3 pub fields) |
| `transfer::SweepHoldController` | struct | opaque | opaque struct (private fields) |
| `transfer::SweepHoldDecision` | enum | frozen | fixed enum (3 variants) |
| `transfer::SweepHoldInput` | struct | frozen | fixed value struct (11 pub fields) |
| `transfer::TRANSFER_CHUNK_BYTES` | const | — | constant |
| `transfer::TransferChunk` | struct | frozen | fixed value struct (7 pub fields) |
| `transfer::TransferFigures` | struct | frozen | fixed value struct (21 pub fields) |
| `transfer::TransferMeter` | struct | opaque | opaque struct (private fields) |
| `transfer::TransferMode` | enum | frozen | fixed enum (2 variants) |
| `transfer::TransferPacer` | struct | opaque | opaque struct (private fields) |
| `transfer::TransferPinRegistry` | struct | opaque | opaque struct (private fields) |
| `transfer::TransferProgress` | struct | frozen | fixed value struct (19 pub fields) |
| `transfer::TransferReceiver` | struct | opaque | opaque struct (private fields) |
| `transfer::TransferSender` | struct | opaque | opaque struct (private fields) |
| `transfer::TransferWaitReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `transfer::WAIT_REPORT_INTERVAL_NS` | const | — | constant |
| `transfer::WhenAbleStatus` | enum | frozen | fixed enum (3 variants) |
| `transfer::WhenAbleTracker` | struct | opaque | opaque struct (private fields) |
| `transfer::cleanup_incoming_orphans` | fn | — | function |
| `transfer::default_repair_max_ns` | fn | — | function |
| `transfer::default_transfer_pin_bytes` | fn | — | function |
| `transfer::derive_transfer_rate` | fn | — | function |
| `transfer::derive_transfer_rate_from_record` | fn | — | function |
| `transfer::device_chunk_limit` | fn | — | function |
| `transfer::device_queue_budget_bytes` | fn | — | function |
| `transfer::evaluate_conditions` | fn | — | function |
| `transfer::floor_round_bytes` | fn | — | function |
| `transfer::load_incoming_pins` | fn | — | function |
| `transfer::load_progress` | fn | — | function |
| `transfer::sweep_order_files` | fn | — | function |
| `transfer::theoretical_pin_bound` | fn | — | function |
| `transfer::verify_sealed_run` | fn | — | function |
| `verify_namespace_snapshot` | fn | — | function |

## `zero-rs-store`

Source root: `crates/store/src/lib.rs` (230 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BackupRecord` | struct | frozen | fixed value struct (6 pub fields) |
| `BackupResult` | struct | frozen | fixed value struct (8 pub fields) |
| `BackupTicket` | struct | opaque | opaque struct (private fields) |
| `CheckFileKind` | enum | frozen | fixed enum (6 variants) |
| `CheckFinding` | struct | frozen | fixed value struct (9 pub fields) |
| `CheckReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (22 pub fields) |
| `DEFAULT_KEEP` | const | — | constant |
| `DEFAULT_MAX_SNAPSHOT_BYTES` | const | — | constant |
| `DiskViewConfig` | struct | frozen | config/options struct (25 pub fields); construct via `Default`/`new` |
| `DiskViewHandle` | struct | opaque | opaque struct (private fields) |
| `DiskViewStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (33 pub fields) |
| `DiskViewStore` | struct | opaque | opaque struct (private fields) |
| `FileSnapshotStore` | struct | opaque | opaque struct (private fields) |
| `FileViewStore` | struct | opaque | opaque struct (private fields) |
| `LogOracle` | trait | — | trait (3 required, 0 default) |
| `LogPositionConfirmation` | enum | frozen | fixed enum (2 variants) |
| `MAX_BATCH_BYTES` | const | — | constant |
| `MemSnapshotStore` | struct | opaque | opaque struct (private fields) |
| `MemViewStore` | struct | opaque | opaque struct (private fields) |
| `PEER_AHEAD_GUIDANCE` | const | — | constant |
| `ReplicaLogReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `RestorePath` | enum | frozen | fixed enum (4 variants) |
| `RestoreReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (8 pub fields) |
| `SnapshotReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `StateViewResources` | struct | opaque | opaque struct (private fields) |
| `StaticLogOracle` | struct | frozen | fixed value struct (3 pub fields) |
| `StoreFinding` | struct | frozen | fixed value struct (3 pub fields) |
| `ViewConfig` | struct | frozen | config/options struct (9 pub fields); construct via `Default`/`new` |
| `ViewReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (9 pub fields) |
| `batches::BATCH_AT` | const | — | constant |
| `batches::BatchReader` | struct | opaque | opaque struct (private fields) |
| `batches::BatchStore` | struct | opaque | opaque struct (private fields) |
| `batches::BootStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (10 pub fields) |
| `batches::DEFAULT_MAX_BATCH_BYTES` | const | — | constant |
| `batches::DOUBT_MARK` | const | — | constant |
| `batches::Held` | enum | frozen | fixed enum (5 variants) |
| `batches::Pending` | struct | opaque | opaque struct (private fields) |
| `batches::RECEIVED_SNAPSHOT` | const | — | constant |
| `batches::StoreStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (14 pub fields) |
| `batches::batch_file` | fn | — | function |
| `batches::batch_of` | fn | — | function |
| `batches::inspect_batch_file` | fn | — | function |
| `batches::legacy_batch_of` | fn | — | function |
| `batches::verify_batches` | fn | — | function |
| `block::BlockBatchInfo` | struct | frozen | fixed value struct (7 pub fields) |
| `block::BlockConfig` | struct | frozen | config/options struct (8 pub fields); construct via `Default`/`new` |
| `block::BlockDevice` | trait | — | trait (5 required, 0 default) |
| `block::BlockGeometry` | struct | frozen | fixed value struct (8 pub fields) |
| `block::BlockStore` | struct | opaque | opaque struct (private fields) |
| `block::BlockStoreStats` | struct | non_exhaustive | `#[non_exhaustive]` struct (11 pub fields) |
| `block::ClusterMeta` | struct | frozen | fixed value struct (4 pub fields) |
| `block::CopyStatus` | enum | frozen | fixed enum (2 variants) |
| `block::DeviceInspection` | struct | frozen | fixed value struct (16 pub fields) |
| `block::FileBlockDevice` | struct | opaque | opaque struct (private fields) |
| `block::FrameSummary` | struct | non_exhaustive | `#[non_exhaustive]` struct (8 pub fields) |
| `block::InspectOptions` | struct | frozen | config/options struct (1 pub field); construct via `Default`/`new` |
| `block::MAX_SEGMENT_SLOTS` | const | — | constant |
| `block::MAX_SEGMENT_UNITS` | const | — | constant |
| `block::MIN_SEGMENT_SLOTS` | const | — | constant |
| `block::NvmeBlockDevice` | struct | opaque | opaque struct (private fields) |
| `block::NvmeCommandRunner` | trait | — | trait (4 required, 1 default) |
| `block::RecoveryReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (8 pub fields) |
| `block::ReleaseReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (2 pub fields) |
| `block::SECTOR_BYTES` | const | — | constant |
| `block::SLOT_ENTRY_BYTES` | const | — | constant |
| `block::SUPERBLOCK_A_LBA` | const | — | constant |
| `block::SUPERBLOCK_B_LBA` | const | — | constant |
| `block::SUPERBLOCK_HEADER_BYTES` | const | — | constant |
| `block::SUPERBLOCK_MAGIC` | const | — | constant |
| `block::SUPERBLOCK_TRAILER_BYTES` | const | — | constant |
| `block::SUPERBLOCK_VERSION` | const | — | constant |
| `block::SegmentSlot` | struct | frozen | fixed value struct (11 pub fields) |
| `block::SegmentTable` | struct | frozen | fixed value struct (7 pub fields) |
| `block::SlotInspection` | struct | frozen | fixed value struct (9 pub fields) |
| `block::SlotState` | enum | frozen | fixed enum (3 variants) |
| `block::Superblock` | struct | frozen | fixed value struct (8 pub fields) |
| `block::TABLE_A_LBA` | const | — | constant |
| `block::TABLE_HEADER_BYTES` | const | — | constant |
| `block::TABLE_MAGIC` | const | — | constant |
| `block::TABLE_TRAILER_BYTES` | const | — | constant |
| `block::TABLE_VERSION` | const | — | constant |
| `block::check_block_range` | fn | — | function |
| `block::compute_geometry` | fn | — | function |
| `block::compute_secret_tag` | fn | — | function |
| `block::dump_device_summary` | fn | — | function |
| `block::dump_device_summary_with` | fn | — | function |
| `block::table_units_for` | fn | — | function |
| `dview::BackupRecordError` | struct | frozen | fixed value struct (3 pub fields) |
| `dview::DEFAULT_CACHE_BYTES` | const | — | constant |
| `dview::DEFAULT_CACHE_META_SHARE` | const | — | constant |
| `dview::DEFAULT_L0_STOP` | const | — | constant |
| `dview::DEFAULT_LEVEL0_RUNS` | const | — | constant |
| `dview::DEFAULT_LEVEL_RATIO` | const | — | constant |
| `dview::DEFAULT_OPEN_FILES` | const | — | constant |
| `dview::DEFAULT_PACE` | const | — | constant |
| `dview::RunCheckCounts` | struct | frozen | fixed value struct (7 pub fields) |
| `dview::backup::BACKUP_DIR_PREFIX` | const | — | constant |
| `dview::backup::BACKUP_HEADER_BYTES` | const | — | constant |
| `dview::backup::BACKUP_HEADER_SEALED_BYTES` | const | — | constant |
| `dview::backup::BACKUP_INDEX_MAGIC` | const | — | constant |
| `dview::backup::BACKUP_INDEX_NAME` | const | — | constant |
| `dview::backup::BACKUP_INDEX_TMP` | const | — | constant |
| `dview::backup::BACKUP_INDEX_VERSION` | const | — | constant |
| `dview::backup::BACKUP_MAGIC` | const | — | constant |
| `dview::backup::BACKUP_RECORD_NAME` | const | — | constant |
| `dview::backup::BACKUP_RECORD_TMP` | const | — | constant |
| `dview::backup::BACKUP_VERSION` | const | — | constant |
| `dview::backup::MAX_INDEXED_BACKUPS` | const | — | constant |
| `dview::backup_dir_name` | fn | — | function |
| `dview::block::BLOCK_HEADER_BYTES` | const | — | constant |
| `dview::block::BLOCK_MAGIC` | const | — | constant |
| `dview::block::BlockError` | struct | frozen | fixed value struct (3 pub fields) |
| `dview::block::BlockHeader` | struct | frozen | fixed value struct (8 pub fields) |
| `dview::block::BlockKind` | enum | frozen | fixed enum (4 variants) |
| `dview::block::DATA_ENTRY_HEADER_BYTES` | const | — | constant |
| `dview::block::DELETE_MARKER` | const | — | constant |
| `dview::block::DataBlock` | struct | opaque | opaque struct (private fields) |
| `dview::block::DataBlockBuilder` | struct | opaque | opaque struct (private fields) |
| `dview::block::DataBlockIter` | struct | opaque | opaque struct (private fields) |
| `dview::block::FilterBlock` | struct | opaque | opaque struct (private fields) |
| `dview::block::INDEX_ENTRY_HEADER_BYTES` | const | — | constant |
| `dview::block::IndexBlock` | struct | opaque | opaque struct (private fields) |
| `dview::block::IndexBlockBuilder` | struct | opaque | opaque struct (private fields) |
| `dview::block::IndexBlockIter` | struct | opaque | opaque struct (private fields) |
| `dview::block::IndexEntry` | struct | frozen | fixed value struct (3 pub fields) |
| `dview::block::MAX_BLOCK_BYTES` | const | — | constant |
| `dview::block::MAX_SINGLE_BLOCK_UNITS` | const | — | constant |
| `dview::block::TOP_ENTRY_HEADER_BYTES` | const | — | constant |
| `dview::block::TopEntry` | struct | frozen | fixed value struct (5 pub fields) |
| `dview::block::TopIndexBlock` | struct | opaque | opaque struct (private fields) |
| `dview::block::TopIndexIter` | struct | opaque | opaque struct (private fields) |
| `dview::block::is_valid_unit` | fn | — | function |
| `dview::block::shortest_separator` | fn | — | function |
| `dview::block::units_for_bytes` | fn | — | function |
| `dview::check::check_backup_dir` | fn | — | function |
| `dview::check::check_view_dir` | fn | — | function |
| `dview::check::check_view_dir_with_clock` | fn | — | function |
| `dview::check::clear_damage_mark` | fn | — | function |
| `dview::filter::BloomFilter` | struct | opaque | opaque struct (private fields) |
| `dview::filter::DEFAULT_FILTER_BITS` | const | — | constant |
| `dview::filter::DEFAULT_FILTER_PROBES` | const | — | constant |
| `dview::filter::FILTER_PAYLOAD_HEADER_BYTES` | const | — | constant |
| `dview::filter::MAX_FILTER_BITS` | const | — | constant |
| `dview::filter::MAX_FILTER_PROBES` | const | — | constant |
| `dview::filter::MIN_FILTER_BYTES` | const | — | constant |
| `dview::filter::encoded_payload_len` | fn | — | function |
| `dview::filter::key_hash` | fn | — | function |
| `dview::filter::probes_for_bits` | fn | — | function |
| `dview::is_complete_backup` | fn | — | function |
| `dview::list_complete_backups` | fn | — | function |
| `dview::manifest::IDENTITY_FIXED_BYTES` | const | — | constant |
| `dview::manifest::MANIFEST_HEADER_BYTES` | const | — | constant |
| `dview::manifest::MANIFEST_HEADER_SEALED_BYTES` | const | — | constant |
| `dview::manifest::MANIFEST_MAGIC` | const | — | constant |
| `dview::manifest::MANIFEST_PREFIX` | const | — | constant |
| `dview::manifest::MANIFEST_RUN_FIXED_BYTES` | const | — | constant |
| `dview::manifest::MANIFEST_TMP` | const | — | constant |
| `dview::manifest::MANIFEST_VERSION` | const | — | constant |
| `dview::manifest::MANIFEST_ZERO` | const | — | constant |
| `dview::manifest::MAX_IDENTITY_BYTES` | const | — | constant |
| `dview::manifest::MAX_LEVELS` | const | — | constant |
| `dview::manifest::MAX_MANIFEST_BYTES` | const | — | constant |
| `dview::manifest::Manifest` | struct | frozen | fixed value struct (3 pub fields) |
| `dview::manifest::ManifestError` | struct | frozen | fixed value struct (5 pub fields) |
| `dview::manifest::ManifestHeader` | struct | frozen | fixed value struct (14 pub fields) |
| `dview::manifest::ManifestIdentity` | struct | frozen | fixed value struct (5 pub fields) |
| `dview::manifest::ManifestRun` | struct | frozen | fixed value struct (2 pub fields) |
| `dview::manifest::is_zero_manifest_name` | fn | — | function |
| `dview::manifest::journal_secret_bytes` | fn | — | function |
| `dview::manifest::manifest_file_name` | fn | — | function |
| `dview::manifest::parse_manifest_name` | fn | — | function |
| `dview::manifest::read_manifest_header` | fn | — | function |
| `dview::manifest::run_header_crc` | fn | — | function |
| `dview::parse_backup_dir_name` | fn | — | function |
| `dview::restore::put_run` | fn | — | function |
| `dview::restore::put_run_with_clock` | fn | — | function |
| `dview::restore::restore_from_backup` | fn | — | function |
| `dview::restore::restore_from_backup_with_clock` | fn | — | function |
| `dview::restore::restore_from_copy` | fn | — | function |
| `dview::restore::restore_from_copy_with_clock` | fn | — | function |
| `dview::restore::restore_from_peer` | fn | — | function |
| `dview::restore::restore_from_peer_with_clock` | fn | — | function |
| `dview::run::DEFAULT_BLOCK_BYTES` | const | — | constant |
| `dview::run::DEFAULT_RUN_BYTES` | const | — | constant |
| `dview::run::DEFAULT_WRITE_BUFFER_BYTES` | const | — | constant |
| `dview::run::RUN_HEADER_BYTES` | const | — | constant |
| `dview::run::RUN_HEADER_SEALED_BYTES` | const | — | constant |
| `dview::run::RUN_MAGIC` | const | — | constant |
| `dview::run::RUN_SUFFIX` | const | — | constant |
| `dview::run::RUN_TMP_SUFFIX` | const | — | constant |
| `dview::run::RUN_VERSION` | const | — | constant |
| `dview::run::RunConfig` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `dview::run::RunDamage` | struct | frozen | fixed value struct (7 pub fields) |
| `dview::run::RunEntry` | type | — | type alias |
| `dview::run::RunError` | enum | frozen | error enum (3 variants) |
| `dview::run::RunHeader` | struct | frozen | fixed value struct (11 pub fields) |
| `dview::run::RunIter` | struct | opaque | opaque struct (private fields) |
| `dview::run::RunMeta` | struct | frozen | fixed value struct (3 pub fields) |
| `dview::run::RunReader` | struct | opaque | opaque struct (private fields) |
| `dview::run::RunWriter` | struct | opaque | opaque struct (private fields) |
| `dview::run::next_run_number` | fn | — | function |
| `dview::run::parse_run_name` | fn | — | function |
| `dview::run::parse_run_tmp_name` | fn | — | function |
| `dview::run::run_file_name` | fn | — | function |
| `dview::run::run_tmp_name` | fn | — | function |
| `dview::run::unit_for_dir` | fn | — | function |
| `latest_intact_snapshot` | fn | — | function |
| `segments::AppendStep` | struct | frozen | fixed value struct (3 pub fields) |
| `segments::DEFAULT_MAX_GROUP_BATCHES` | const | — | constant |
| `segments::DEFAULT_MAX_IN_FLIGHT` | const | — | constant |
| `segments::DEFAULT_MAX_IN_FLIGHT_BYTES` | const | — | constant |
| `segments::MAX_SEGMENT_UNITS` | const | — | constant |
| `segments::PARK_DIR` | const | — | constant |
| `segments::Pending` | struct | opaque | opaque struct (private fields) |
| `segments::SegmentConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `segments::SegmentCounters` | struct | non_exhaustive | `#[non_exhaustive]` struct (24 pub fields) |
| `segments::SegmentReader` | struct | opaque | opaque struct (private fields) |
| `segments::SegmentStore` | struct | opaque | opaque struct (private fields) |
| `segments::Shape` | struct | opaque | opaque struct (private fields) |
| `segments::WriteUnitTooLarge` | struct | frozen | fixed value struct (2 pub fields) |
| `segments::pool_file` | fn | — | function |
| `segments::pool_of` | fn | — | function |
| `segments::segment_file` | fn | — | function |
| `segments::segment_of` | fn | — | function |
| `segments::verify_segments` | fn | — | function |
| `verify_snapshots` | fn | — | function |
| `verify_view` | fn | — | function |

## `zero-rs-tenancy`

Source root: `ext/tenancy/src/lib.rs` (18 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ConfigError` | enum | frozen | error enum (4 variants) |
| `Limit` | struct | frozen | fixed value struct (2 pub fields) |
| `MAX_TENANT_LEN` | const | — | constant |
| `RateLimit` | struct | opaque | opaque struct (private fields) |
| `SEPARATOR` | const | — | constant |
| `Scope` | enum | frozen | fixed enum (2 variants) |
| `ServerNameRule` | enum | frozen | fixed enum (2 variants) |
| `TenantCheck` | struct | opaque | opaque struct (private fields) |
| `join_key` | fn | — | function |
| `rate::DEFAULT_MAX_BUCKETS` | const | — | constant |
| `rate::MAX_BUCKETS` | const | — | constant |
| `rate::MAX_OVERRIDES` | const | — | constant |
| `split_key` | fn | — | function |
| `tenant::MAX_PRINCIPALS` | const | — | constant |
| `tenant::MAX_PRINCIPAL_LEN` | const | — | constant |
| `tenant::MAX_SERVER_NAMES` | const | — | constant |
| `tenant::MAX_SERVER_NAME_LEN` | const | — | constant |
| `valid_tenant` | fn | — | function |

## `zero-rs-testkit`

Source root: `crates/testkit/src/lib.rs` (47 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `HeldClock` | struct | opaque | opaque struct (private fields) |
| `Inbox` | struct | unit | unit struct |
| `Ledger` | struct | unit | unit struct |
| `LogKind` | enum | frozen | fixed enum (2 variants) |
| `MapStore` | struct | opaque | opaque struct (private fields) |
| `MemLog` | struct | opaque | opaque struct (private fields) |
| `Shelf` | struct | opaque | opaque struct (private fields) |
| `check_log` | fn | — | function |
| `check_log_kind` | fn | — | function |
| `check_log_on_disk` | fn | — | function |
| `inbox::Closed` | struct | unit | unit struct |
| `inbox::Command` | enum | frozen | fixed enum (2 variants) |
| `inbox::Count` | struct | frozen | newtype/tuple value (1 pub field) |
| `inbox::Fact` | enum | frozen | fixed enum (1 variant) |
| `inbox::Query` | enum | frozen | fixed enum (1 variant) |
| `inbox::State` | struct | frozen | fixed value struct (1 pub field) |
| `inbox::is_closed` | fn | — | function |
| `ledger::Answer` | struct | frozen | newtype/tuple value (1 pub field) |
| `ledger::Balance` | struct | frozen | newtype/tuple value (1 pub field) |
| `ledger::Command` | enum | frozen | fixed enum (8 variants) |
| `ledger::Fact` | enum | frozen | fixed enum (6 variants) |
| `ledger::Query` | enum | frozen | fixed enum (3 variants) |
| `ledger::Rejection` | enum | frozen | fixed enum (2 variants) |
| `ledger::State` | struct | frozen | fixed value struct (4 pub fields) |
| `shelf::Answer` | enum | frozen | fixed enum (3 variants) |
| `shelf::COUNTS` | const | — | constant |
| `shelf::Command` | enum | frozen | fixed enum (12 variants) |
| `shelf::Fact` | enum | frozen | fixed enum (8 variants) |
| `shelf::ITEMS` | const | — | constant |
| `shelf::MISSED` | const | — | constant |
| `shelf::Query` | enum | frozen | fixed enum (4 variants) |
| `shelf::SUM_LIMIT` | const | — | constant |
| `shelf::TAGS` | const | — | constant |
| `shelf::number` | fn | — | function |
| `state::At` | struct | frozen | fixed value struct (3 pub fields) |
| `state::Decided` | type | — | type alias |
| `state::TimerLog` | struct | frozen | fixed value struct (1 pub field) |
| `stores::CommitHook` | struct | opaque | opaque struct (private fields) |
| `stores::IoSteps` | struct | opaque | opaque struct (private fields) |
| `stores::SHA256_ABC` | const | — | constant |
| `stores::SHA256_EMPTY` | const | — | constant |
| `stores::StepKind` | enum | frozen | fixed enum (12 variants) |
| `stores::check_blob_store` | fn | — | function |
| `stores::check_snapshot_store` | fn | — | function |
| `stores::check_staging_blob_store` | fn | — | function |
| `stores::check_tenant_keyed_blob_store` | fn | — | function |
| `stores::check_view_store` | fn | — | function |

## `zero-rs-transport`

Source root: `crates/transport/src/lib.rs` (60 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `Aes256GcmTicketer` | struct | opaque | opaque struct (private fields) |
| `BLOCK_SIZE` | const | — | constant |
| `BlockId` | struct | opaque | opaque struct (private fields) |
| `BlockPool` | struct | opaque | opaque struct (private fields) |
| `ByteLink` | trait | — | trait (9 required, 26 default) |
| `CertTable` | struct | opaque | opaque struct (private fields) |
| `ClientAuth` | enum | frozen | fixed enum (2 variants) |
| `ClientCerts` | struct | opaque | opaque struct (private fields) |
| `ClientIdentity` | struct | opaque | opaque struct (private fields) |
| `Crls` | struct | frozen | fixed value struct (2 pub fields) |
| `DEFAULT_CLIENT_SESSION_CACHE_SIZE` | const | — | constant |
| `DEFAULT_SESSION_CACHE_SIZE` | const | — | constant |
| `DEFAULT_TICKET_LIFETIME_SECS` | const | — | constant |
| `KtlsExtracted` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `KtlsLink` | struct | opaque | opaque struct (private fields) |
| `LONGEST_DATAGRAM` | const | — | constant |
| `LinkLimits` | struct | frozen | config/options struct (2 pub fields); construct via `Default`/`new` |
| `MAX_BLOCKS` | const | — | constant |
| `MAX_SESSION_CACHE_SIZE` | const | — | constant |
| `QuicConfig` | struct | frozen | config/options struct (14 pub fields); construct via `Default`/`new` |
| `QuicConn` | struct | opaque | opaque struct (private fields) |
| `QuicEndpoint` | struct | opaque | opaque struct (private fields) |
| `QuicGroup` | struct | opaque | opaque struct (private fields) |
| `QuicHandle` | struct | opaque | opaque struct (private fields) |
| `ServerCerts` | struct | opaque | opaque struct (private fields) |
| `ServerRoots` | struct | opaque | opaque struct (private fields) |
| `ShmClientConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `ShmHandshake` | struct | opaque | opaque struct (private fields) |
| `ShmLink` | struct | opaque | opaque struct (private fields) |
| `ShmServerConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `TcpLink` | struct | opaque | opaque struct (private fields) |
| `TlsClientLink` | struct | opaque | opaque struct (private fields) |
| `TlsLink` | struct | opaque | opaque struct (private fields) |
| `TlsProfile` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `TlsSessionResumptionConfig` | struct | frozen | config/options struct (6 pub fields); construct via `Default`/`new` |
| `Transmit` | struct | frozen | fixed value struct (5 pub fields) |
| `TransportError` | enum | frozen | error enum (4 variants) |
| `accept_shm` | fn | — | function |
| `certificate_dns_names` | fn | — | function |
| `check_crls` | fn | — | function |
| `classical_crypto_provider` | fn | — | function |
| `client_config` | fn | — | function |
| `client_config_with_resumption` | fn | — | function |
| `client_session_cache` | fn | — | function |
| `connect_shm` | fn | — | function |
| `fast_resumption_client_config` | fn | — | function |
| `insecure_client_config` | fn | — | function |
| `mutual_client_config` | fn | — | function |
| `mutual_client_config_from` | fn | — | function |
| `mutual_server_config` | fn | — | function |
| `mutual_verifiers` | fn | — | function |
| `pq_crypto_provider` | fn | — | function |
| `server_config` | fn | — | function |
| `server_config_from` | fn | — | function |
| `server_config_from_with_resumption` | fn | — | function |
| `server_config_from_with_resumption_clock` | fn | — | function |
| `server_config_from_with_session_cache` | fn | — | function |
| `server_config_with_resumption` | fn | — | function |
| `server_config_with_resumption_clock` | fn | — | function |
| `server_config_with_session_cache` | fn | — | function |

## `zero-rs-wal`

Source root: `crates/wal/src/lib.rs` (157 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ArchiveHookError` | enum | frozen | error enum (5 variants) |
| `ArchiveReplayError` | enum | frozen | error enum (6 variants) |
| `ArchiveReplaySpec` | struct | non_exhaustive | `#[non_exhaustive]` struct (7 pub fields) |
| `ArchiveStreamError` | enum | non_exhaustive | `#[non_exhaustive]` enum (2 variants) |
| `ArchivedRecord` | struct | frozen | fixed value struct (4 pub fields) |
| `BatchError` | struct | frozen | newtype/tuple value (1 pub field) |
| `BatchHeader` | struct | frozen | fixed value struct (6 pub fields) |
| `BatchInfo` | struct | frozen | fixed value struct (5 pub fields) |
| `BatchMark` | enum | frozen | fixed enum (3 variants) |
| `CallbackWatermarkListener` | struct | frozen | newtype/tuple value (1 pub field) |
| `CausalEnvelope` | struct | frozen | fixed value struct (7 pub fields) |
| `CoalescedDelta` | struct | frozen | public-field struct |
| `CompactedDeltas` | struct | frozen | fixed value struct (4 pub fields) |
| `CopiedSegment` | struct | frozen | fixed value struct (9 pub fields) |
| `CopyStatus` | enum | frozen | fixed enum (6 variants) |
| `DEFAULT_HYSTERESIS_PCT` | const | — | constant |
| `DEFAULT_PATH_SAMPLE_CACHE_TTL` | const | — | constant |
| `DEFAULT_SHED_WATERMARK_PCT` | const | — | constant |
| `DEFAULT_WARN_WATERMARK_PCT` | const | — | constant |
| `DEFAULT_WATERMARK_RETRY_AFTER_MS` | const | — | constant |
| `DELTA_BATCH_HEADER_LEN` | const | — | constant |
| `DELTA_BATCH_MAGIC` | const | — | constant |
| `DELTA_WAL_RECORD_MAGIC` | const | — | constant |
| `DELTA_WIRE_VER_CURRENT` | const | — | constant |
| `DELTA_WIRE_VER_MAX` | const | — | constant |
| `DELTA_WIRE_VER_MIN` | const | — | constant |
| `DELTA_WIRE_VER_PREV` | const | — | constant |
| `DeltaBatch` | struct | frozen | fixed value struct (8 pub fields) |
| `DeltaCompactor` | trait | — | trait (1 required, 0 default) |
| `DeltaCursor` | struct | frozen | fixed value struct (3 pub fields) |
| `DeltaRecord` | struct | frozen | fixed value struct (6 pub fields) |
| `DeltaScopeFilter` | struct | frozen | fixed value struct (2 pub fields) |
| `DeltaWireError` | enum | frozen | error enum (7 variants) |
| `DirWormArchive` | struct | opaque | opaque struct (private fields) |
| `DiskSpaceSample` | struct | frozen | fixed value struct (2 pub fields) |
| `DiskUsageSource` | trait | — | trait (1 required, 0 default) |
| `ENVELOPE_HEADER_LEN` | const | — | constant |
| `ENVELOPE_MAGIC` | const | — | constant |
| `ENVELOPE_MAX_LEN` | const | — | constant |
| `ENVELOPE_MIN_LEN` | const | — | constant |
| `ENVELOPE_SCHEMA_VER` | const | — | constant |
| `EnvelopeDecodeError` | enum | frozen | error enum (6 variants) |
| `GROUP_AREA_MAX` | const | — | constant |
| `LastWriteWinsCompactor` | struct | unit | unit struct |
| `LogSecret` | struct | opaque | opaque struct (private fields) |
| `MAX_DELTA_BATCH_BYTES` | const | — | constant |
| `MAX_DELTA_BATCH_COALESCED` | const | — | constant |
| `MAX_DELTA_BATCH_CURSORS` | const | — | constant |
| `MAX_DELTA_BATCH_RECORDS` | const | — | constant |
| `MAX_ENVELOPE_SCHEMA_VER` | const | — | constant |
| `ManualDiskUsage` | struct | opaque | opaque struct (private fields) |
| `MemWormArchive` | struct | opaque | opaque struct (private fields) |
| `NoopDeltaCompactor` | struct | unit | unit struct |
| `PathDiskUsage` | struct | opaque | opaque struct (private fields) |
| `SEALED_ENVELOPE_HEADER_LEN` | const | — | constant |
| `SEALED_ENVELOPE_TRAILER_LEN` | const | — | constant |
| `SUPERBLOCK_MARK_NAME` | const | — | constant |
| `SUPERBLOCK_NAME` | const | — | constant |
| `SUPERBLOCK_TWIN_NAME` | const | — | constant |
| `SealedWalSegment` | struct | frozen | fixed value struct (5 pub fields) |
| `SegmentSummary` | struct | non_exhaustive | `#[non_exhaustive]` struct (6 pub fields) |
| `SimDiskUsage` | struct | opaque | opaque struct (private fields) |
| `StorageWatermarkConfig` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `StorageWatermarkEvent` | struct | frozen | fixed value struct (5 pub fields) |
| `StorageWatermarkLevel` | enum | frozen | fixed enum (3 variants) |
| `StorageWatermarkListener` | trait | — | trait (1 required, 0 default) |
| `StorageWatermarkMonitor` | struct | opaque | opaque struct (private fields) |
| `StorageWatermarkStats` | struct | frozen | stats/report struct (11 pub fields); read via field access |
| `StoreKind` | enum | frozen | fixed enum (2 variants) |
| `Superblock` | struct | opaque | opaque struct (private fields) |
| `SuperblockReadOnlyFence` | struct | frozen | fixed value struct (2 pub fields) |
| `SuperblockReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (5 pub fields) |
| `SuperblockState` | struct | frozen | fixed value struct (14 pub fields) |
| `SuperblockWireVersions` | struct | frozen | fixed value struct (2 pub fields) |
| `Wal` | struct | opaque | opaque struct (private fields) |
| `WalArchiveCallback` | trait | — | trait (1 required, 0 default) |
| `WalConfig` | struct | frozen | config/options struct (3 pub fields); construct via `Default`/`new` |
| `WalFinding` | struct | frozen | fixed value struct (3 pub fields) |
| `WalReader` | struct | opaque | opaque struct (private fields) |
| `WalReport` | struct | non_exhaustive | `#[non_exhaustive]` struct (15 pub fields) |
| `WatermarkConfigError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (3 variants) |
| `WatermarkDecision` | enum | frozen | fixed enum (3 variants) |
| `WatermarkShedError` | struct | frozen | fixed value struct (5 pub fields) |
| `WatermarkedWal` | struct | opaque | opaque struct (private fields) |
| `WatermarkedWalError` | enum | frozen | error enum (3 variants) |
| `WormArchiveSink` | enum | frozen | fixed enum (2 variants) |
| `WritePriority` | enum | frozen | fixed enum (2 variants) |
| `batch::BATCH_FLAG_GROUP` | const | — | constant |
| `batch::BATCH_FLAG_INCARNATION` | const | — | constant |
| `batch::BATCH_FLAG_INCARNATION_RESERVED` | const | — | constant |
| `batch::BATCH_HEADER` | const | — | constant |
| `batch::batch_header_hash` | fn | — | function |
| `batch::batch_header_hash_for` | fn | — | function |
| `batch::batch_len` | fn | — | function |
| `batch::batch_records` | fn | — | function |
| `batch::check_replica_batch` | fn | — | function |
| `batch::check_replica_batch_mark` | fn | — | function |
| `batch::decode_batch_header` | fn | — | function |
| `batch::decode_replica_batch_header` | fn | — | function |
| `batch::decode_replica_batch_header_mark` | fn | — | function |
| `batch::encode_batch_header` | fn | — | function |
| `batch::encode_batch_header_with_mark` | fn | — | function |
| `batch::encode_incarnation_batch` | fn | — | function |
| `batch::encode_marked_batch` | fn | — | function |
| `batch::encode_marked_batch_header` | fn | — | function |
| `check_batch` | fn | — | function |
| `compute_high_water_cursors` | fn | — | function |
| `decode_delta_batch` | fn | — | function |
| `decode_delta_batch_with_bounds` | fn | — | function |
| `decode_enveloped_record` | fn | — | function |
| `decode_wal_delta_record` | fn | — | function |
| `drop_prepared_above_gap` | fn | — | function |
| `encode_batch` | fn | — | function |
| `encode_delta_batch` | fn | — | function |
| `encode_enveloped_record` | fn | — | function |
| `encode_wal_delta_record` | fn | — | function |
| `has_envelope_magic` | fn | — | function |
| `list_headed_segments` | fn | — | function |
| `list_segments` | fn | — | function |
| `mark_superblock_recovering` | fn | — | function |
| `merge_delta_cursor` | fn | — | function |
| `parse_enveloped_record_view` | fn | — | function |
| `read_segment_header` | fn | — | function |
| `read_superblock_segment_secret` | fn | — | function |
| `read_superblock_wire_versions` | fn | — | function |
| `replay_archived_segments` | fn | — | function |
| `replay_archived_segments_up_to` | fn | — | function |
| `replay_archived_segments_with_spec` | fn | — | function |
| `restore_wal_dir_from_archive` | fn | — | function |
| `scan_copied_segment` | fn | — | function |
| `segments::Anchor` | struct | frozen | fixed value struct (3 pub fields) |
| `segments::Classed` | struct | frozen | fixed value struct (9 pub fields) |
| `segments::HeaderCopy` | struct | frozen | fixed value struct (3 pub fields) |
| `segments::Item` | struct | frozen | fixed value struct (3 pub fields) |
| `segments::ItemKind` | enum | frozen | fixed enum (4 variants) |
| `segments::Kept` | struct | frozen | fixed value struct (7 pub fields) |
| `segments::Layout` | struct | opaque | opaque struct (private fields) |
| `segments::MAX_UNIT` | const | — | constant |
| `segments::MIN_SEGMENT_UNITS` | const | — | constant |
| `segments::MIN_UNIT` | const | — | constant |
| `segments::Mark` | struct | frozen | fixed value struct (7 pub fields) |
| `segments::ReplicaSegment` | struct | frozen | fixed value struct (5 pub fields) |
| `segments::Scanned` | struct | frozen | fixed value struct (6 pub fields) |
| `segments::Step` | enum | frozen | fixed enum (5 variants) |
| `segments::Unsound` | struct | frozen | newtype/tuple value (1 pub field) |
| `segments::check_replica_frame` | fn | — | function |
| `segments::check_replica_frame_marked` | fn | — | function |
| `segments::check_replica_frame_with_mark` | fn | — | function |
| `segments::class_log` | fn | — | function |
| `segments::class_log_with` | fn | — | function |
| `segments::encode_replica_frame` | fn | — | function |
| `segments::encode_replica_frame_marked` | fn | — | function |
| `segments::encode_replica_frame_with_mark` | fn | — | function |
| `segments::frame_fits` | fn | — | function |
| `segments::replica_frame_batch` | fn | — | function |
| `segments::scan_segment` | fn | — | function |
| `stream_archived_segments` | fn | — | function |
| `unwrap_enveloped_record` | fn | — | function |
| `usage_percent` | fn | — | function |
| `verify_superblock` | fn | — | function |
| `verify_wal` | fn | — | function |

## `zero-rs-web`

Source root: `protocols/web/src/lib.rs` (87 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `BroadcastSink` | trait | — | trait (1 required, 4 default) |
| `FanoutReport` | struct | frozen | stats/report struct (5 pub fields); read via field access |
| `GatewayHandler` | struct | opaque | opaque struct (private fields) |
| `KtlsDirectSink` | struct | opaque | opaque struct (private fields) |
| `MediaType` | struct | opaque | opaque struct (private fields) |
| `OriginPolicy` | struct | opaque | opaque struct (private fields) |
| `ParsedId` | enum | frozen | fixed enum (2 variants) |
| `PlainBinding` | struct | opaque | opaque struct (private fields) |
| `PlainConfig` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `PolicyError` | struct | opaque | opaque struct (private fields) |
| `Router` | struct | opaque | opaque struct (private fields) |
| `ScratchEncryptor` | trait | — | trait (1 required, 0 default) |
| `ScratchTlsRecipient` | struct | opaque | opaque struct (private fields) |
| `SharedFrame` | struct | opaque | opaque struct (private fields) |
| `SinkOutcome` | struct | non_exhaustive | `#[non_exhaustive]` struct (3 pub fields) |
| `SinkStatus` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `WebLimits` | struct | frozen | config/options struct (5 pub fields); construct via `Default`/`new` |
| `WebTally` | struct | opaque | opaque struct (private fields) |
| `error::error_body` | fn | — | function |
| `error::json_string` | fn | — | function |
| `error_response` | fn | — | function |
| `fanout_shared_frame` | fn | — | function |
| `fanout_shared_frame_tls_fallback` | fn | — | function |
| `fanout_shared_frame_with_scratch` | fn | — | function |
| `flush_shared_sinks` | fn | — | function |
| `flush_tls_recipients_tls_fallback` | fn | — | function |
| `flush_tls_recipients_with_scratch` | fn | — | function |
| `parse_mark` | fn | — | function |
| `parse_mark_with_incarnation` | fn | — | function |
| `parse_position_with_incarnation` | fn | — | function |
| `plain::SUBPROTOCOL` | const | — | constant |
| `plain::SUBPROTOCOL_V2` | const | — | constant |
| `plain::SUBPROTOCOL_V3` | const | — | constant |
| `plain::bearer_token` | fn | — | function |
| `plain::blob_id` | fn | — | function |
| `plain::parse_blob_id` | fn | — | function |
| `plain::parse_position` | fn | — | function |
| `promise_refusal_response` | fn | — | function |
| `refusal_name` | fn | — | function |
| `refusal_response` | fn | — | function |
| `refusal_status` | fn | — | function |
| `sse::KEEP_ALIVE` | const | — | constant |
| `sse::MAX_RUN_TAG_LEN` | const | — | constant |
| `sse::comment` | fn | — | function |
| `sse::decode_run_text` | fn | — | function |
| `sse::encode_run_tag` | fn | — | function |
| `sse::event` | fn | — | function |
| `sse::id_only` | fn | — | function |
| `sse::is_text` | fn | — | function |
| `sse::lagged` | fn | — | function |
| `sse::lagged_terminal` | fn | — | function |
| `sse::position_text` | fn | — | function |
| `sse::push` | fn | — | function |
| `sse::push_as` | fn | — | function |
| `sse::push_with_id` | fn | — | function |
| `sse::push_without_id` | fn | — | function |
| `sse::response_head` | fn | — | function |
| `sse::write_mark_id` | fn | — | function |
| `sse::write_place_id` | fn | — | function |
| `strip_incarnation` | fn | — | function |
| `upgrade_required` | fn | — | function |
| `ws::DEFAULT_MAX_MESSAGE` | const | — | constant |
| `ws::Decoder` | struct | opaque | opaque struct (private fields) |
| `ws::MAX_CONTROL_PAYLOAD` | const | — | constant |
| `ws::Opcode` | enum | frozen | fixed enum (6 variants) |
| `ws::Received` | enum | frozen | fixed enum (2 variants) |
| `ws::ServerSocket` | struct | opaque | opaque struct (private fields) |
| `ws::WsError` | struct | frozen | fixed value struct (2 pub fields) |
| `ws::WsEvent` | enum | frozen | fixed enum (4 variants) |
| `ws::accept_key` | fn | — | function |
| `ws::close::GOING_AWAY` | const | — | constant |
| `ws::close::INTERNAL_ERROR` | const | — | constant |
| `ws::close::INVALID_PAYLOAD` | const | — | constant |
| `ws::close::MESSAGE_TOO_BIG` | const | — | constant |
| `ws::close::NORMAL` | const | — | constant |
| `ws::close::NO_STATUS` | const | — | constant |
| `ws::close::POLICY_VIOLATION` | const | — | constant |
| `ws::close::PROTOCOL_ERROR` | const | — | constant |
| `ws::close::TRY_AGAIN_LATER` | const | — | constant |
| `ws::close::UNSUPPORTED_DATA` | const | — | constant |
| `ws::encode_close` | fn | — | function |
| `ws::encode_frame` | fn | — | function |
| `ws::encode_message` | fn | — | function |
| `ws::encode_ping` | fn | — | function |
| `ws::encode_pong` | fn | — | function |
| `ws::is_valid_close_code` | fn | — | function |
| `ws::is_valid_key` | fn | — | function |

## `zero-rs-wire`

Source root: `crates/wire/src/lib.rs` (128 public items).

| Item | Kind | Decision | Notes |
|---|---|---|---|
| `ABANDONED` | const | — | constant |
| `ALG_AES_256_GCM` | const | — | constant |
| `ALG_CHACHA20_POLY1305` | const | — | constant |
| `ALG_RESERVED_START` | const | — | constant |
| `ALPN` | const | — | constant |
| `Attached` | struct | frozen | fixed value struct (6 pub fields) |
| `CAUSAL_ENVELOPE_FRAME` | const | — | constant |
| `CausalEnvelope` | struct | frozen | fixed value struct (7 pub fields) |
| `ClientCodec` | struct | opaque | opaque struct (private fields) |
| `ClientConfig` | struct | frozen | config/options struct (2 pub fields); construct via `Default`/`new` |
| `ClientError` | enum | non_exhaustive | `#[non_exhaustive]` error enum (7 variants) |
| `ClientEvent` | enum | frozen | fixed enum (3 variants) |
| `ClientFrame` | enum | frozen | fixed enum (6 variants) |
| `CryptoError` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `Direction` | enum | frozen | fixed enum (2 variants) |
| `ENVELOPE_HEADER_LEN` | const | — | constant |
| `ENVELOPE_MAGIC` | const | — | constant |
| `ENVELOPE_MAX_LEN` | const | — | constant |
| `ENVELOPE_MIN_LEN` | const | — | constant |
| `ENVELOPE_SCHEMA_VER` | const | — | constant |
| `Ed25519KeyPair` | struct | opaque | opaque struct (private fields) |
| `EnvelopeDecodeError` | enum | frozen | error enum (6 variants) |
| `Es256KeyPair` | struct | opaque | opaque struct (private fields) |
| `Frame` | struct | frozen | fixed value struct (2 pub fields) |
| `FrameDecoder` | struct | opaque | opaque struct (private fields) |
| `FrameError` | enum | frozen | error enum (4 variants) |
| `FrameLimits` | struct | frozen | config/options struct (4 pub fields); construct via `Default`/`new` |
| `MAX_ENVELOPE_SCHEMA_VER` | const | — | constant |
| `MlDsa65KeyPair` | struct | opaque | opaque struct (private fields) |
| `OutboundBatch` | struct | opaque | opaque struct (private fields) |
| `PREFACE` | const | — | constant |
| `REFUSED_STREAM` | const | — | constant |
| `Rs256KeyPair` | struct | opaque | opaque struct (private fields) |
| `RsaKeySize` | enum | non_exhaustive | `#[non_exhaustive]` enum (3 variants) |
| `SEALED_FRAME_MAGIC` | const | — | constant |
| `SEALED_FRAME_PREFIX_LEN` | const | — | constant |
| `SEALED_FRAME_VERSION` | const | — | constant |
| `SealedFrameError` | enum | non_exhaustive | `#[non_exhaustive]` enum (6 variants) |
| `SealedFrameHeader` | struct | frozen | fixed value struct (4 pub fields) |
| `SignatureAlg` | enum | non_exhaustive | `#[non_exhaustive]` enum (5 variants) |
| `VERSION` | const | — | constant |
| `WireCarrier` | struct | opaque | opaque struct (private fields) |
| `WireConfig` | struct | frozen | config/options struct (13 pub fields); construct via `Default`/`new` |
| `WireVersionCheckError` | enum | frozen | error enum (3 variants) |
| `WireVersionPolicy` | struct | frozen | fixed value struct (3 pub fields) |
| `check_peer_wire_version` | fn | — | function |
| `crypto::ED25519_PUBLIC_KEY_LEN` | const | — | constant |
| `crypto::ED25519_SEED_LEN` | const | — | constant |
| `crypto::ED25519_SIGNATURE_LEN` | const | — | constant |
| `crypto::ES256_PUBLIC_KEY_LEN` | const | — | constant |
| `crypto::ES256_SCALAR_LEN` | const | — | constant |
| `crypto::ES256_SIGNATURE_LEN` | const | — | constant |
| `crypto::ML_DSA_65_PUBLIC_KEY_LEN` | const | — | constant |
| `crypto::ML_DSA_65_SEED_LEN` | const | — | constant |
| `crypto::ML_DSA_65_SIGNATURE_LEN` | const | — | constant |
| `crypto::RS256_MIN_MODULUS_LEN` | const | — | constant |
| `decode_causal_envelope_frame` | fn | — | function |
| `frame::ATTACH` | const | — | constant |
| `frame::ATTACHED` | const | — | constant |
| `frame::ATTACHED_MAX_BATCH` | const | — | constant |
| `frame::ATTACHED_MAX_BATCH_FRAME` | const | — | constant |
| `frame::ATTACHED_MAX_FRAME` | const | — | constant |
| `frame::BLOB_OVERSIZE_FACTOR` | const | — | constant |
| `frame::CAPABILITIES` | const | — | constant |
| `frame::CAP_AFFINE` | const | — | constant |
| `frame::CAP_BATCHES` | const | — | constant |
| `frame::CAP_BATCHES_BYTES` | const | — | constant |
| `frame::CAP_BATCHES_ENTRIES` | const | — | constant |
| `frame::CAP_MARKS` | const | — | constant |
| `frame::CAP_MOVED` | const | — | constant |
| `frame::CAP_NOT_LEADER` | const | — | constant |
| `frame::CAP_PROMISE` | const | — | constant |
| `frame::CAP_REPLY_ERASED` | const | — | constant |
| `frame::CAP_WITHHELD` | const | — | constant |
| `frame::CLIENT_HELLO_LEN` | const | — | constant |
| `frame::ClientHello` | struct | frozen | fixed value struct (3 pub fields) |
| `frame::DEFAULT_MAX_BATCH` | const | — | constant |
| `frame::DEFAULT_MAX_BATCH_FRAME` | const | — | constant |
| `frame::DEFAULT_MAX_BLOB_FRAME` | const | — | constant |
| `frame::DEFAULT_MAX_FRAME` | const | — | constant |
| `frame::FIRST_SKIPPABLE` | const | — | constant |
| `frame::GOAWAY` | const | — | constant |
| `frame::HEADER_LEN` | const | — | constant |
| `frame::HELLO` | const | — | constant |
| `frame::HELLO_MAGIC` | const | — | constant |
| `frame::LEGACY_MAX_OUTBOUND` | const | — | constant |
| `frame::LOAD_BLOB` | const | — | constant |
| `frame::MAX_ATTACH` | const | — | constant |
| `frame::MAX_ATTACHED` | const | — | constant |
| `frame::MAX_BATCH` | const | — | constant |
| `frame::MAX_BATCH_CREDENTIAL` | const | — | constant |
| `frame::MAX_BLOB_CREDENTIAL` | const | — | constant |
| `frame::MAX_GOAWAY_DETAIL` | const | — | constant |
| `frame::MAX_HELLO` | const | — | constant |
| `frame::MAX_PING` | const | — | constant |
| `frame::MESSAGE` | const | — | constant |
| `frame::MESSAGE_BATCH` | const | — | constant |
| `frame::NOT_LEADER_PING` | const | — | constant |
| `frame::OUTBOUND` | const | — | constant |
| `frame::OUTBOUND_BATCH` | const | — | constant |
| `frame::OVERSIZE_FACTOR` | const | — | constant |
| `frame::PING` | const | — | constant |
| `frame::PONG` | const | — | constant |
| `frame::STORE_BLOB` | const | — | constant |
| `frame::ServerHello` | struct | frozen | fixed value struct (13 pub fields) |
| `frame::is_skippable` | fn | — | function |
| `frame::put_attach` | fn | — | function |
| `frame::put_attached` | fn | — | function |
| `frame::put_goaway` | fn | — | function |
| `frame::put_load_blob` | fn | — | function |
| `frame::put_message` | fn | — | function |
| `frame::put_message_batch` | fn | — | function |
| `frame::put_outbound` | fn | — | function |
| `frame::put_outbound_batch` | fn | — | function |
| `frame::put_ping` | fn | — | function |
| `frame::put_pong` | fn | — | function |
| `frame::put_server_hello` | fn | — | function |
| `frame::put_store_blob` | fn | — | function |
| `put_causal_envelope_frame` | fn | — | function |
| `sign_ed25519` | fn | — | function |
| `sign_es256` | fn | — | function |
| `sign_rs256` | fn | — | function |
| `verify_ed25519` | fn | — | function |
| `verify_es256` | fn | — | function |
| `verify_es256_asn1` | fn | — | function |
| `verify_ml_dsa_65` | fn | — | function |
| `verify_rs256` | fn | — | function |
| `verify_signature` | fn | — | function |
