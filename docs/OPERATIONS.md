# Operations

Runbook and reference for operating a zero-rs node or replication group: every
health entry, Prometheus metric family, in-process counter, refusal code,
operator HTTP endpoint, `zr-ctl` command, and recovery procedure.

Related documents: [ARCHITECTURE.md](ARCHITECTURE.md),
[FORMATS.md](FORMATS.md), [GUARANTEES.md](GUARANTEES.md),
[TUNING.md](TUNING.md), [WIRE.md](WIRE.md), [RELEASING.md](RELEASING.md), and
[DECISIONS.md](DECISIONS.md).

Everything on this page describes what the code does. Numeric decision labels
(`D<nnn>`) refer to [DECISIONS.md](DECISIONS.md).

## Operational surfaces at a glance

| Surface | Where served | Authentication | Blocking behavior |
|---|---|---|---|
| Application listeners: commands, queries, subscriptions, signals, blobs | Every listener given to `ServerBuilder::listen` and its variants (HTTP, HTTPS, HTTP/3, native, MQTT, SMTP, SMTPS, shared memory) | None unless checks are installed with `ServerBuilder::checks` (for example `TokenAuth`); `Server::builder` starts with an empty lineup that admits every caller | Non-blocking on the edge; commands and queries are queued to their partition |
| `GET /healthz` | Configured by `ServerConfig::health_listeners` (default `None`: every HTTP, HTTPS, and HTTP/3 listener, redacted on public listeners and full on `metrics_listeners`/`admin_listeners`; `Some(vec![])` disables everywhere; `Some(indices)` mounts only there with full detail) | None (public listeners redact free-form error, warning, panic, follower, and log-damage strings) | Non-blocking; reads last-published runtime and edge health |
| `GET /metrics` | Only `ServerConfig::metrics_listeners` (none by default; D454) | None by default; bind to a private listener | Non-blocking; reads last-published atomics and snapshots each latency histogram once per scrape |
| `/admin/*` | Only `ServerConfig::admin_listeners` (none by default) | `ServerConfig::admin_token` (`Authorization: Bearer`) or HTTPS client cert chaining to `admin_roots`; `POST` also requires `x-zr-admin` | Validates on edge, queues async job to `zr-admin`, returns `202 Accepted` at once |
| `zr-ctl` | Standalone CLI (`zero-rs-client`, features `tls` and `dir` enabled by default) | `--token-file` or `--tls --roots ... --cert ... --key ...` for `/admin/*` | HTTP/1.1 with `--timeout` (default `5 s`), or local filesystem streaming in 64 KiB buffers |

**A server is open until checks are installed.** A server built without
`ServerBuilder::checks` authenticates nobody: whoever reaches one of its
listeners can send commands, queries, signals and subscriptions, store and
read blobs, and read `/healthz`, without a credential. Bind such a server to
loopback only. Before binding an address other hosts can reach, install an
authenticating check (`TokenAuth` of `zero-rs-auth`, or a check of your own
in `Slot::Authenticate`), and keep `/metrics` and `/admin/*` on listeners of
their own.

### Structured operational logging

`crates/runtime/src/events.rs` (D810, #269, re-exported from `zero-rs-runtime`
and `zero-rs-server`) provides opt-in, zero-hot-path-overhead structured
operational event logging:

- **API and encoding:** `EventSink`, `NoopEventSink`, `EventSinkHandle` (a
  single `Option` check when disabled, so zero formatting, allocation, or I/O
  occurs), and `LogEventSink` (queue depth `DEFAULT_LOG_QUEUE_CAPACITY = 1_024`
  over `zr_base::mpsc`, drained by an unpinned `zr-log` background thread so
  slow `stderr` pipes or disks never block partition or edge threads). Emits
  borrowed `OperationalEvent<'a>` records across 27 `EventKind<'a>` variants in
  either `LogFormat::Text` (`key=value`) or `LogFormat::Json` (JSON lines),
  prefixed by RFC 3339 UTC microsecond timestamps
  (`format_rfc3339_utc_micros`).
- **Rate limiting and D440 redaction:** network-triggerable refusals
  (`PeerLinkRefused`, `ClientTlsRefused`, and unauthorized `AdminAction`
  events) are capped by a lock-free per-second limiter
  (`REFUSAL_RATE_LIMIT_PER_SEC = 64`), carrying `suppressed=N` onto the next
  emitted line in a later window and onto the shutdown summary. Events omit
  secrets and raw capability digests (`REDACTED = "[REDACTED]"`,
  `redact_secret`, `redact_bearer_principal`, `redact_blob_kind`,
  `BlobSummary`), and `LogEventSink` additionally redacts `Bearer ...` and
  secret-bearing `key=value` fragments before encoding.
- **Replica events:** `Replica::set_record_events` / `Replica::take_events`
  record opt-in `ReplicaEvent` items (`BatchDamaged`, `BatchRepaired`,
  `PrimarySteppedDown`, `DistrustedLogAtOpen`, `ProtocolAnomaly`) without
  altering `zr_cluster::Output`.
- **Wiring:** attach a sink with `Runtime::builder(app).event_sink(sink)` (inherited
  automatically by `Server::builder(&runtime)` unless overridden via
  `ServerBuilder::event_sink`), or pass `--log stderr` / `--log-file <PATH>` and
  `--log-format text|json` to `zr-ledger`.

---

## Health entries

`GET /healthz` (and `HEAD /healthz`; other methods return `405` with
`allow: GET, HEAD`) returns `application/json` with `cache-control: no-store`.
Use `ServerConfig::health_listeners` (`ServerBuilder::health_listeners` or
`ServerBuilder::listen_with_health`) to restrict or disable `/healthz`: when
`None` (default), public HTTP/HTTPS/HTTP/3 listeners keep the top-level JSON
schema while redacting free-form strings (`stopped`, `followers`,
`log_retention_warnings`, `scrub.log`, `udp`, and `dead_edges` omit string
fields; `sweep_error` and `watch_error` report `"redacted"` when non-null), and
listeners in `metrics_listeners` or `admin_listeners` return full detail.
`Some(vec![])` unmounts `/healthz` everywhere (`404`); `Some(indices)` mounts
full-detail `/healthz` only on those listeners.
The top-level `status` value and HTTP status code follow two rules:

- **`ok` (HTTP `200`)**: `Health::is_ok()` and `ServerHealth::is_ok()` are both
  `true`. Every partition is serving and not stalled (and in a replication
  group, no active held partition has been without a primary past `3 *
  election_timeout`), no follower is failing or slow, no blob sweep failed, no
  blob worker lost its store, the stall watch is running, scrub found no damage,
  no timer is stuck, no thread left at shutdown still runs, every edge thread
  is alive, and no UDP socket has persistent read errors. Standing warnings
  (`storage_not_local`, `log_cut`, `log_retention_warnings`, `peers_refused`,
  `missing_blobs`, `run_book`, `refused`, `windows`, `unknown_messages`,
  `unreadable_messages`) leave `status` at `ok`.
- **`degraded` (HTTP `200`)**: no partition has stopped and no edge thread has
  died, yet `Health::is_ok()` or `ServerHealth::is_ok()` is `false`. Note that
  a non-empty `Health::stuck_timers` sets `status` to `degraded` even though
  the timer list itself is exposed only in-process on `Health`.
- **`stopped` (HTTP `503`)**: at least one partition is in `stopped` or at
  least one edge thread is in `dead_edges`. Neither restarts automatically. If
  every edge thread dies, `/healthz` answers nothing because all listeners
  close.

`zr-ctl health` exits `0` only on HTTP `200` with `status` equal to `ok`, and
exits `1` for `degraded` or `stopped`.

### `GET /healthz` JSON fields

| Key | Parent | Type / values | Affects `status` | Meaning | Operator action |
|---|---|---|---|---|---|
| `status` | root | `"ok"`, `"degraded"`, `"stopped"` | summary | Overall server health summary (`503` when `"stopped"`, `200` otherwise). | Route traffic away on `"stopped"`; inspect non-empty entries on `"degraded"`. |
| `partitions` | root | `u32` | No | Total partitions configured on the runtime. | Confirm it matches the expected node layout. |
| `stopped` | root | array of objects | `stopped` (`503`) | Partitions halted after a storage failure or panic. | Follow [Partition halted after a failed write or sync](#partition-halted-after-a-failed-write-or-sync). |
| `partition` | `stopped[]`, `stalled[]`, `followers[]`, `follower_lag[]`, `scrub.log[]` | `u32` | — | Zero-based partition id of the entry. | Correlate with `p<NNNN>` on disk and `partition="<id>"` in `/metrics`. |
| `reason` | `stopped[]`, `dead_edges[]` | string | — | Panic text or storage/poll error that halted the partition or edge thread. | Capture in incident log before restarting; check storage or application logs. |
| `stalled` | root | array of objects | `degraded` | Partitions whose log write-and-sync (or replica batch release) has been outstanding past `RuntimeConfig::stall_after` (default `2 s`). | Follow [Stalled storage device](#stalled-storage-device). |
| `waited_ms` | `stalled[]` | `u64` | — | Milliseconds the outstanding disk operation has waited. | Monitor growth; check kernel block I/O queues, device errors, and latency. |
| `left_running` | root | `usize` | `degraded` | Threads left running after `Runtime::shutdown()` hit `shutdown_grace` that have not yet exited. Each holds the directory `lock` until it ends. | Wait until `0` before reopening the directory; otherwise start fails with `RuntimeError::StorageInUse`. |
| `followers` | root | array of objects | `degraded` | Followers currently failing (`snapshots`, view name, sink name, `blob pins`, `archive`, or `catch-up`). Panics begin with `panicked:`. | Follow [Failing or lagging follower or sink](#failing-or-lagging-follower-or-sink). |
| `follower` | `followers[]`, `follower_lag[]` | string | — | Name of the follower (`"snapshots"`, view name, sink name, `"blob pins"`, `"archive"`, or `"catch-up"`). | Identify the specific view, sink, snapshot standby, archive follower, or catch-up stream. |
| `error` | `followers[]`, `udp[]` | string | — | Last error reported by the failing follower or UDP socket. | Diagnose downstream disk/permissions/corruption or host UDP buffer errors. |
| `follower_lag` | root | array of objects | `degraded` if any `slow` is `true` | Live lag sample for every active follower on every partition. | Alert when `slow` is `true`, `cut` is `true`, or `bytes` climbs toward disk limits. |
| `kind` | `follower_lag[]` | `"snapshot"`, `"view"`, `"sink"`, `"blob_pins"` | — | Follower category (`FollowerKind::as_str`). | Distinguishes snapshot standby, views, sinks, and staged-blob pinning. |
| `records` | `follower_lag[]` | `u64` | — | Durable records behind the end of the partition's log. | Track trend under steady write load; rising values mean follower cannot keep pace. |
| `bytes` | `follower_lag[]` | `u64` or `null` | — | Whole on-disk log file bytes holding durable records past the follower (`0` when caught up; `null` when the log reader cannot measure bytes). | Compare with free disk space and `max_follower_lag_bytes`. |
| `since_progress_ms` | `follower_lag[]` | `u64` | — | Milliseconds elapsed since the follower last advanced (or since start if it has not yet moved). | Normal on quiet partitions when `records == 0`; investigate when `records > 0`. |
| `slow` | `follower_lag[]` | `bool` | `degraded` when `true` | `true` when `records > 0` and the follower made no progress for at least `follower_slow_after` (default `30 s`). | Inspect follower errors, downstream I/O, or sink contention. |
| `cut` | `follower_lag[]` | `bool` | No (cut sinks also populate `followers`) | `true` once a capped sink exceeded `max_follower_lag_bytes` and stopped holding log release back. | Reseed (`SinkEvent::ReseedRequired`), rebuild, or drop the sink before restarting. |
| `missing_blobs` | root | `u64` | No | Committed facts since start whose named blob was absent when pinned (only counted when staging is active; replayed facts count again on restart). | Inspect in-process `Health::last_missing`; confirm commands decide within `blob_ttl` and clocks did not jump forward. |
| `sweep_error` | root | string or `null` | `degraded` when non-null | Error from the last sweep of expired staged blobs. Sweeps retry automatically every `sweep_every` (default `60 s`). | Check blob directory permissions, disk space, and filesystem health. |
| `watch_error` | root | string or `null` | `degraded` when non-null | Reason the stall watchdog thread is not running (for example, left running at shutdown). While set, stalls cannot be detected. | Treat stall monitoring as blind; plan a clean process restart. |
| `blob_workers` | root | array of `usize` | `degraded` when non-empty | Worker indices whose blob store panicked or was left running at shutdown. Panic text is withheld on HTTP so blob names cannot leak. | Inspect in-process `Health::blob_workers` and restart; if all workers fail, every blob request is refused. |
| `scrub` | root | object (`log`, `blobs`) | `degraded` when damage present | Summary of checksum/integrity damage found by periodic scrub or at open under a covering snapshot. | Follow [Cold-segment scrubbing and snapshot-covered damage](#cold-segment-scrubbing-and-snapshot-covered-damage). |
| `log` | `scrub` | array of objects | `degraded` when non-empty | Latest 16 log damage records per partition (`Health::log_damage`), oldest first, including snapshot-covered damage noticed at open. | Back up immediately, let retention move past covered segments, check SMART/dmesg, and run `zr-ctl verify`. |
| `segment` | `scrub.log[]` | string | — | Segment file name (`ScrubDamage::unit`) containing the damage. | Locate inside `p<NNNN>/log/`. |
| `offset` | `scrub.log[]` | `u64` | — | Byte offset within the file where the failing unit starts. | Include when reporting storage anomalies or comparing against `zr-ctl verify`. |
| `why` | `scrub.log[]` | string | — | Human-readable description of the failed check (checksum, header, padding, chain). | Distinguishes bit rot, torn writes, and non-zero padding. |
| `expected` | `scrub.log[]` | string | — | Expected checksum, hash, or position in hex (empty when not applicable, such as non-zero padding). | Record for hardware/filesystem forensics. |
| `found` | `scrub.log[]` | string | — | Actual checksum, hash, or position found in hex (empty when not applicable). | Record for hardware/filesystem forensics. |
| `blobs` | `scrub` | `u64` | `degraded` when `> 0` | Count of permanent blobs whose content no longer matches their name. Names are withheld on HTTP because shared names grant read access. | Inspect in-process `Health::last_blob_damage` or run `zr-ctl verify --blobs <DIR>` offline; restore damaged blobs from backup. |
| `log_cut` | root | array of objects | No (warning) | One entry per partition whose log's open at this start cut off sealed batches beyond a batch it took for a torn write (`Health::log_cut`): `partition`; `at`, the first position cut; `batches`, how many sealed batches after it; `first` and `last`, the positions they held. Only with `log_writes_in_flight` above 1; it stands until the next start. A crash leaves such batches unacknowledged, but damage at rest to one of the last acknowledged batches looks the same (docs/GUARANTEES.md, case 5). | Compare `at`..`last` with commits clients were told of; if any was cut, restore from a backup or an archive. Check SMART/dmesg. |
| `storage_not_local` | root | string or `null` | No (warning) | Filesystem kind when `DirStorage::allow_not_local()` explicitly allowed storage whose locks may not exclude another host. | Confirm externally that only one process ever mounts and opens this data directory. |
| `peers_refused` | root | `usize` | No | Count of peers refused since start for differing partition count or routing seed. Addresses are withheld on HTTP. | Inspect in-process `Health::peers_refused`; fix misconfigured peer before rejoining it. |
| `storage_watermark` | root | object | `degraded` when `level` is `"shed"` | Present when `RuntimeConfig::storage_watermark` is enabled (`Builder::storage_watermark`). Summarizes disk occupancy, watermark level, and eviction/shedding counters. | At `"warn"`, verify cached-blob eviction reclaimed headroom; at `"shed"`, reclaim disk space or expand storage below `shed_pct - hysteresis_pct` (`88%` by default). |
| `level` | `storage_watermark` | `"normal"`, `"warn"`, `"shed"` | `degraded` when `"shed"` | Current storage watermark operating regime (`< 80%`, `80%..90%`, `>= 90%` by default, with `2%` downward hysteresis). | Page on `"shed"` (`HTTP 200` `"degraded"`); external client writes are shed while consensus, snapshots, log release, and sweeps continue. |
| `used_bytes` | `storage_watermark` | `u64` | — | Most recently sampled storage consumption in bytes. | Compare against `total_bytes` and growth rate. |
| `total_bytes` | `storage_watermark` | `u64` | — | Configured storage quota or filesystem total capacity in bytes. | Expand volume or adjust quota if sustained usage exceeds `warn_pct`. |
| `usage_pct` | `storage_watermark` | `u8` (`0..=100`) | — | Most recently observed integer storage utilization percentage. | Alert at `>= 80` (`warn_pct`) and page at `>= 90` (`shed_pct`). |
| `warn_transitions` | `storage_watermark` | `u64` | — | Transitions into `"warn"` since start. | Frequent climbs indicate tight disk headroom or undersized blob cache target. |
| `shed_transitions` | `storage_watermark` | `u64` | — | Transitions into `"shed"` since start. | Non-zero means external client writes experienced capacity backpressure. |
| `recovery_transitions` | `storage_watermark` | `u64` | — | Downward transitions out of `"shed"` or `"warn"` after hysteresis cleared. | Confirms eviction, log release, or operator cleanup restored headroom. |
| `non_critical_shed` | `storage_watermark` | `u64` | — | External client commands and blob uploads shed with `RefusalCode::Overloaded` at or above `shed_pct`. | Correlate with `zr_storage_watermark_shed_total` and free disk space. |
| `evictions` | `storage_watermark` | `u64` | — | Cached-blob eviction passes triggered on entering `"warn"` or `"shed"` that reclaimed at least one blob. | Verify registered `BlobCacheEvictor` instances have evictable cache entries. |
| `reclaimed_bytes` | `storage_watermark` | `u64` | — | Cumulative on-disk bytes reclaimed across triggered cached-blob eviction passes. | Compare against `used_bytes` drop after `"warn"` transitions. |
| `incarnation_changes` | root | `u64` | No | Total memory-ack incarnation changes decided by partitions on this node as view-change collector since start (`MemoryAcks::On`). | Inspect `last_incarnation_changes` and runtime logs for affected partitions and lost positions above `boundary`. |
| `incarnation_changes_auto` | root | `u64` | No | Incarnation changes decided automatically (`OnLoss::Automatic`, all `n` members anchored, outside `incarnation_auto_window_ms`). | Correlate with power-loss or simultaneous node-restart events. |
| `incarnation_changes_operator` | root | `u64` | No | Incarnation changes decided under an operator `accept-loss` quorum (`POST /admin/accept-loss` / `zr-ctl accept-loss`). | Audit operator change logs and reconcile clients above `boundary`. |
| `last_incarnation_changes` | root | array of objects | No | Oldest-first ring (up to `16` per partition) of decided incarnation changes on this node. | Reconcile application state for any memory-acknowledged writes strictly above `boundary` in the closed incarnation. |
| `view` | `last_incarnation_changes[]` | `u64` | — | View number in which the new incarnation was decided. | Correlate with view-change logs and `/admin/members/<partition>`. |
| `incarnation` | `last_incarnation_changes[]` | `u32` | — | Newly opened incarnation number (`>= 1`). | Compare with `MemoryStats::incarnation` and `Handle::boundaries`. |
| `boundary` | `last_incarnation_changes[]` | `u64` (`Lsn`) | — | Highest durable log position preserved from the closed incarnation (`incarnation - 1`); memory-acknowledged positions above `boundary` may be lost. | Re-read or replay upstream inputs for positions above `boundary`. |
| `boundary_hash` | `last_incarnation_changes[]` | `u64` | — | Chained log hash at `boundary` (`0` when `boundary == 0`). | Cross-check boundary identity across replicas. |
| `decided_at` | `last_incarnation_changes[]` | `u64` | — | Wall-clock decision timestamp in milliseconds since the Unix epoch. | Compare against `incarnation_auto_window_ms` and outage timeline. |
| `cause` | `last_incarnation_changes[]` | `"automatic"`, `"operator"` | — | Whether the new incarnation opened automatically or via an operator `accept-loss` quorum. | Verify expected `OnLoss` policy (`Automatic` vs `Operator`). |
| `dir_sync_retries` | root | `u64` | No | Cumulative single-batch directory-sync retries across group partitions (`BatchStore` and `SegmentStore` park `doubt.mark` + fresh `.part` rewrite, D835). | Non-zero indicates transient filesystem/storage directory-sync faults that succeeded on their single retry; inspect kernel/SMART logs. |
| `edges` | root | `usize` | No | Number of edge threads the server started with. | Compare against `dead_edges` length and `ServerConfig::edges`. |
| `udp` | root | array of objects | `degraded` when non-empty | UDP sockets whose reads failed continuously for at least one second with no successful read between. Clears automatically when a read succeeds. | Check socket buffers, interface link state, firewall/ICMP errors, and `zr_edge_udp_read_errors_total`. |
| `edge` | `udp[]`, `dead_edges[]` | `usize` | — | Zero-based edge thread index. | Correlate with `edge="<id>"` in `/metrics`. |
| `listener` | `udp[]` | `usize` | — | Zero-based index into `ServerConfig::listeners`. | Identify which HTTP/3 listener socket is failing. |
| `dead_edges` | root | array of objects | `stopped` (`503`) | Edge threads that exited from a panic or failed poll (`ServerHealth::dead`). Never restarted; their sockets are closed. | Drain and restart the server process; review `on_edge_failure` (`EdgeFailure::Report` vs `EdgeFailure::Stop`). |

### Runtime `Health` fields (`Runtime::health` and `Handle::health`)

Every `pub` field on `zr_runtime::Health` (`#[non_exhaustive]`):

| Field | Type | Affects `is_ok()` | In `/healthz` | Meaning and action |
|---|---|---|---|---|
| `partitions` | `u32` | No | Yes (`partitions`) | Number of partitions in the runtime. |
| `stopped` | `Vec<(PartitionId, String)>` | Yes (`503`) | Yes (`stopped`) | Halted partitions and reason string. Restart after verifying storage. |
| `followers` | `Vec<(PartitionId, String, String)>` | Yes | Yes (`followers`) | Failing followers `(partition, name, error)`. Includes `catch-up` (clears when log releases past damaged position, except panic entries which remain until restart). |
| `missing_blobs` | `u64` | No | Yes (`missing_blobs`) | Count of committed facts naming a blob absent during pinning. |
| `last_missing` | `Vec<MissingBlob>` | No | No (privacy) | Oldest-first ring of latest 16 (`RECENT_MISSING`) missing blobs; each has `partition`, `lsn`, and `blob`. Check client upload-to-decide timing vs `blob_ttl`. |
| `sweep_error` | `Option<String>` | Yes | Yes (`sweep_error`) | Last staged-blob sweep error; retries every `sweep_every`. |
| `watch_error` | `Option<String>` | Yes | Yes (`watch_error`) | Why the stall watchdog is not running. |
| `storage_not_local` | `Option<String>` | No | Yes (`storage_not_local`) | Non-local filesystem type explicitly allowed via `DirStorage::allow_not_local()`. |
| `run_book` | `Option<String>` | No | No | Non-fatal anomaly in the record of runs at open (missing, unreadable, failed check, or log read failure while validating prior runs). Kept until restart; resumes from unverified runs past their start answer `Lagged` once. Inspect storage and run `zr-ctl verify` at maintenance. |
| `blob_workers` | `Vec<(usize, String)>` | Yes | Indices only (`blob_workers`) | `(worker_index, reason)` for blob workers whose store panicked or was left at shutdown. Handle logs carefully if text may contain blob names. |
| `refused` | `Vec<(&'static str, String)>` | No | No | Optional tuning settings from `RuntimeConfig` the OS refused or noted at start (e.g., `pin_from`, `keep_off`, `huge_pages`, `prefault`, `lock_memory`, `local_memory`, `direct_io`, `disk_spin`). See [TUNING.md](TUNING.md). |
| `log_damage` | `Vec<(PartitionId, ScrubDamage)>` | Yes | Yes (`scrub.log`) | Latest 16 damaged log units per partition (`ScrubDamage`: `unit`, `offset`, `why`, `expected`, `found`), including snapshot-covered damage found at open. |
| `log_cut` | `Vec<(PartitionId, OpenCut)>` | No | Yes (`log_cut`) | Warning per partition whose log's open at this start cut off sealed batches beyond a batch it took for a torn write (`OpenCut`: `at`, the first position cut; `batches`; `first` and `last`, the positions those batches held). Only with `log_writes_in_flight` above 1: a crash leaves such batches unacknowledged, but damage at rest to one of the last acknowledged batches looks the same, and the open cannot tell the two apart (docs/GUARANTEES.md, case 5). Compare the positions with commits clients were told of; if any was cut, restore from a backup or an archive, and check the device. |
| `blob_damage` | `u64` | Yes | Yes (`scrub.blobs`) | Total permanent blobs found damaged by the scrub since start. |
| `last_blob_damage` | `Vec<ScrubDamage>` | No (counted in `blob_damage`) | No (privacy) | Oldest-first ring of latest 16 damaged blobs (`unit`, `offset`, `why`, `expected`, `found`). Do not publish raw names to untrusted users. |
| `stalled` | `Vec<(PartitionId, Duration)>` | Yes | Yes (`stalled`) | Partitions with a log write-and-sync (or replica release) waiting past `stall_after`. |
| `left_running` | `usize` | Yes | Yes (`left_running`) | Threads left running by `Runtime::shutdown()` still holding storage. |
| `windows` | `Vec<BreachWindow>` | No | No | For applications with tables: per-partition time spent within one minute of a record-limit breach (`partition`, `nanos`, `breaches` — first 64 tenants plus `(others)`). Review tenant payloads approaching record limits. |
| `stuck_timers` | `Vec<(PartitionId, u64)>` | **Yes** | Indirectly (`status: "degraded"`) | For applications with tables: `(partition, timer_id)` whose command was dropped 100 times in a row. Retried until one runs; inspect application handler and record size limits. |
| `peers_refused` | `Vec<String>` | No | Count only (`peers_refused`) | Latest 16 peers refused for mismatched partition count or routing seed (includes peer address and proven replica id). Reconfigure or wipe the mismatched peer. |
| `unknown_messages` | `u64` | No | No | Peer messages dropped because their tag is unknown (expected during rolling upgrades from a newer peer; links stay up). |
| `unreadable_messages` | `u64` | No | No | Peer messages dropped because they failed to decode at the link's negotiated peer protocol version. Unexpected from a healthy peer; investigate faulty software or network interference. |
| `last_dropped` | `Vec<DroppedMessage>` | No | No | Newest dropped peer message per replica slot plus one unattributed slot (up to 16; `DroppedMessage`: `from`, `version`, `error`). |
| `follower_lag` | `Vec<FollowerLag>` | Yes (when any `slow` is `true`) | Yes (`follower_lag`) | Active follower lag entries (`FollowerLag`: `partition`, `kind` [`FollowerKind`: `Snapshot`, `View`, `Sink`, `BlobPins`], `follower`, `records`, `bytes`, `since_progress`, `slow`, `cut`). |
| `without_primary` | `Vec<(PartitionId, Duration)>` | **Yes** (`degraded` when non-empty) | Yes (`without_primary`: `{"partition":<id>,"without_primary_ms":<ms>}`, keys `partition`, `without_primary_ms`) | Active non-retired, non-stopped group partitions that have been without a serving primary for at least `3 * election_timeout` (including lone backups stuck in pre-vote after losing majority). Restore missing replicas or investigate network partitions. |
| `log_retention_warnings` | `Vec<(PartitionId, String)>` | No | Yes (`log_retention_warnings`: `{"partition":<id>,"warning":"..."}`, keys `partition`, `warning`) | Non-fatal warning per partition when an active follower retains at least 50% of its configured lag cap, 50% of `GroupConfig::max_batches`, or 50% of available device free space. |
| `command_latency` | `Latency` | No | No (on `/metrics`) | Merged nanosecond command latency summary across all partitions (`Latency`: `count`, `p50`, `p99`, `p999`, `max`). |
| `blobs_whole` | `bool` | No | No | `true` when no blob store is configured, on a single node, with a group-shared store, or once a group replica has finished merging covering name lists from a quorum of other whole replicas; `false` while catching up after a lost disk or skipped pin checkpoint. |
| `blobs_wanted` | `usize` | No | No | Distinct blobs named by committed facts that group pin followers are currently waiting on peers to supply or confirm absent. Stays elevated if fewer than a quorum of whole replicas are reachable for an unknown blob. |
| `views_out_of_service` | `u64` | **Yes** (`degraded` when `> 0`) | Indirectly (`followers`, `status: "degraded"`) | Monotonic count of views placed out of service on this node (marked damaged or started behind the log's start). Each view is also listed in `followers` prefixed with `out of service:`. |
| `view_pins_dropped` | `u64` | No | No | Monotonic count of view backup log pins dropped after passing `view_pin_bytes`, the group batch cap (`max_batches - 2 * snapshot_every`), or log start `P + 1`. Appends are never refused for a pin. |
| `view_marks_cleared` | `Vec<(PartitionId, String, u64)>` | No | No | Per-view durable count of damage marks removed offline after a clean full check (`MARKS_CLEARED`), reported at startup for views with count `> 0`. |
| `view_pin_notes` | `Vec<(PartitionId, String, String)>` | No | No | Latest dropped-pin health line per `(partition, view)` (`backup at P no longer pins the log: ...`), cleared only if a newer backup supersedes `P`. |
| `view_pin_warning` | `Option<String>` | No | No | Non-fatal startup warning emitted when `view_pin_bytes` summed across partitions with pin-capable views exceeds available device free space. |
| `views_made_exports` | `u64` | No | No | Cumulative disk-backed reader views converted into hard-linked files under `exports/` when the shared device `view_pool_bytes` budget filled. |
| `views_revoked_for_budget` | `u64` | No | No | Cumulative disk-backed reader views revoked because neither `view_pool_bytes` nor the partition's `export_bytes` budget could keep them. |
| `device_rate_binds` | `Vec<(PartitionId, String)>` | No | No | Active warning per disk-backed partition whose merge threads waited on the write pace alone under a stated or lowered device rate. |
| `device_rate_provisional_binds` | `Vec<(PartitionId, String)>` | No | No | Active warning per disk-backed partition whose merge threads waited on the pace or thread count under a provisional device rate. |
| `device_rate_low` | `Vec<(PartitionId, String)>` | No | No | Active warning per disk-backed partition whose lowest 24-hour counted device-rate window fell below 80% of `min(B, L)`. |
| `device_record_missing` | `Vec<(PartitionId, String)>` | No | No | Non-fatal warning per disk-backed partition opened without a valid persisted `device` rate record (started at the capped provisional rate). |
| `filters_not_pinned` | `Vec<(PartitionId, String)>` | No | No | Active warning per disk-backed partition whose shared block cache pinned half cannot hold all filter and index bytes declared by live run footers. |
| `storage_watermark` | `Option<StorageWatermarkStats>` | **Yes** (`degraded` when `level == Shed`) | Yes (`storage_watermark`) | Latest storage capacity watermark level (`Normal`, `Warn`, `Shed`), byte occupancy, and transition/shedding counters when `RuntimeConfig::storage_watermark` is enabled (`None` when disabled). `Shed` marks `is_ok()` `false` while keeping `/healthz` at HTTP `200` `"degraded"`. |
| `storage_watermark_evictions` | `u64` | No | Yes (`storage_watermark.evictions`) | Cumulative cached-blob eviction passes triggered by `BlobEvictingWatermarkListener` on entering `Warn` or `Shed` that reclaimed at least one cached blob. |
| `storage_watermark_reclaimed_bytes` | `u64` | No | Yes (`storage_watermark.reclaimed_bytes`) | Cumulative on-disk bytes reclaimed by storage watermark cached-blob eviction passes. |
| `incarnation_changes` | `u64` | No | Yes (`incarnation_changes`) | Cumulative memory-ack incarnation changes decided by partitions on this node as view-change collector since start. |
| `incarnation_changes_auto` | `u64` | No | Yes (`incarnation_changes_auto`) | Cumulative automatic memory-ack incarnation changes decided on this node since start. |
| `incarnation_changes_operator` | `u64` | No | Yes (`incarnation_changes_operator`) | Cumulative operator-waived (`accept_loss`) memory-ack incarnation changes decided on this node since start. |
| `last_incarnation_changes` | `Vec<IncarnationChange>` | No | Yes (`last_incarnation_changes`) | Up to `16` most recent `IncarnationChange` entries per partition (`partition`, `view`, `incarnation`, `boundary`, `boundary_hash`, `decided_at`, `cause`), each also logged once to `stderr` when decided. |
| `dir_sync_retries` | `u64` | No | Yes (`dir_sync_retries`) | Cumulative single-batch directory-sync retries across all group partitions since start (D835). |

### Server `ServerHealth` fields (`Server::health`)

| Field | Type | Affects `is_ok()` | In `/healthz` | Meaning and action |
|---|---|---|---|---|
| `edges` | `usize` | No | Yes (`edges`) | Edge thread count configured at server start. |
| `udp` | `Vec<(usize, usize, String)>` | Yes (`degraded`) | Yes (`udp`) | `(edge, listener, error)` for UDP sockets failing reads for at least 1 s. |
| `dead` | `Vec<(usize, String)>` | Yes (`stopped`, `503`) | Yes (`dead_edges`) | `(edge, reason)` for edge threads that died from a panic or failed poll. |
| `request_latency` | `Latency` | No | No (on `/metrics`) | Merged nanosecond request latency summary across all edge threads (`count`, `p50`, `p99`, `p999`, `max`). |

---

## Metrics and counters

`GET /metrics` (content type `text/plain; version=0.0.4; charset=utf-8`,
`cache-control: no-store`; D454, D455) emits up to **81** Prometheus families.
Counter names end in `_total`; gauges do not. Caller-supplied follower labels
escape `\`, `"`, and `\n`.

`zr-ctl stats` fetches `GET /metrics` and groups figures under `partition <id>`,
`edge <id>`, and `server` (with `--json`:
`{"partitions":[...],"edges":[...],"server":{...}}`). Every scrape reads each
partition and edge latency histogram once so the sum of per-thread
`samples_total` matches the server-wide merged `samples_total`.

### Partition Prometheus families

All 31 families carry label `partition="<id>"`.

| Metric | Type | Unit | Meaning | Action when elevated |
|---|---|---|---|---|
| `zr_partition_commands_total` | counter | commands | Commands offered to the engine. | Normal traffic indicator; watch balance across partitions for hot routing keys. |
| `zr_partition_accepted_total` | counter | commands | Commands accepted (excluding duplicates). | Compare with `zr_partition_commands_total` and `zr_partition_records_total`. |
| `zr_partition_rejected_total` | counter | commands | Commands rejected by application `decide` logic. | Investigate application validation rules or misbehaving clients. |
| `zr_partition_duplicates_total` | counter | commands | Commands answered from the idempotency table. | High spikes indicate client retries (network blips, failovers, or elevated latency). |
| `zr_partition_queries_total` | counter | queries | Queries answered by the partition. | Normal traffic indicator; verify read routing and hot keys. |
| `zr_partition_signals_total` | counter | signals | Signals passed through the partition. | Normal traffic indicator. |
| `zr_partition_refused_total` | counter | requests | Requests refused inside the engine (excludes queue-full refusals in `zr_partition_queue_refused_total`). | Check refusal codes (`NotLeader`, `Stopped`, `TooLarge`, table/timer bounds). |
| `zr_partition_records_total` | counter | records | Committed records written to the log. | Track write rate against `snapshot_every` and disk retention budget. |
| `zr_partition_batches_total` | counter | batches | Batches made durable on disk (or committed in group). | Compare `records / batches` to check group-commit batching efficiency. |
| `zr_partition_pushes_total` | counter | items | Push items queued for active subscribers. | Compare with `zr_partition_lagged_total` for fan-out pressure. |
| `zr_partition_lagged_total` | counter | drops | Subscribers dropped for lagging behind their buffer or released log. | Increase client consumption speed, tune `subscription_buffer`, or shard topics. |
| `zr_partition_catch_up_damaged_total` | counter | drops | Subscriber catch-ups ended with `RefusalCode::Damaged` (`16`) because a log record failed checksum or decode (`LogError::Io` still counts as `Lagged`). | Immediately inspect `/healthz` (`followers` `"catch-up"` and `scrub.log`) and follow [Cold-segment scrubbing and snapshot-covered damage](#cold-segment-scrubbing-and-snapshot-covered-damage). |
| `zr_partition_timers_fired_total` | counter | timers | Durable timers fired. | Normal workload indicator. |
| `zr_partition_timers_dropped_total` | counter | timers | Timers recorded as fired with nothing else because their command record exceeded max single-append log batch size. | Fix oversized timer command payload or increase segment size. |
| `zr_partition_waiting` | gauge | outcomes | Request outcomes waiting for disk durability (or log check on resume). | Sustained climb signals slow disk syncs, stall, or replication quorum delay. |
| `zr_partition_subscriptions` | gauge | subscriptions | Active subscriptions held by the partition (including those catching up). | Watch against memory and `max_subscriptions_per_key`. |
| `zr_partition_remembered` | gauge | entries | Entries currently in the idempotency table. | Normal up to configured table capacity. |
| `zr_partition_timers` | gauge | timers | Durable timers currently scheduled. | Compare against `EngineStats::max_timers` to avoid `timer_refusals`. |
| `zr_partition_assigned_lsn` | gauge | LSN | Last position assigned to a record. | Compare delta `assigned - durable` for in-flight durability depth. |
| `zr_partition_durable_lsn` | gauge | LSN | Last position known durable. | Flatline under active load signals disk stall, lost quorum, or stopped partition. |
| `zr_partition_stopped` | gauge | bool (`0`/`1`) | `1` once the partition has halted, `0` while serving. | Page immediately; follow [Partition halted after a failed write or sync](#partition-halted-after-a-failed-write-or-sync). |
| `zr_partition_queued` | gauge | requests | Requests currently waiting in the partition's intake queue. | Rising depth precedes `zr_partition_queue_refused_total` and latency spikes. |
| `zr_partition_queue_capacity` | gauge | requests | Maximum requests the partition's intake queue holds (`RuntimeConfig::request_queue`, default `16,384`). | Reference denominator for queue fill ratio. |
| `zr_partition_queue_refused_total` | counter | requests | Requests refused as `Overloaded` because the partition queue (or port/tenant share) was full. | Shed load, check hot keys, inspect `edge_share` / `tenant_share`, or check disk stalls. |
| `zr_partition_scrub_damage_total` | counter | segments | Damaged log segments reported once by periodic scrub or snapshot-covered open damage. | Page immediately; follow [Cold-segment scrubbing and snapshot-covered damage](#cold-segment-scrubbing-and-snapshot-covered-damage). |
| `zr_partition_stalls_total` | counter | writes | Log write-and-sync operations (or replica releases) that waited longer than `stall_after` (counted once each). | Follow [Stalled storage device](#stalled-storage-device). |
| `zr_partition_resubmits_total` | counter | submissions | Whole `io_uring` submissions re-entered after kernel returned `EAGAIN` or `EBUSY` (up to `4` tries per submission). | Non-zero signals kernel memory pressure or completion-queue saturation on Linux. |
| `zr_partition_resubmit_pause_microseconds_total` | counter | microseconds | Cumulative sleep time before resubmitting `EAGAIN`-refused `io_uring` submissions (`1 ms` doubling, up to `15 ms` per append). | Correlate with p99 command latency spikes and host memory pressure. |
| `zr_partition_incarnation_changes_total` | counter | changes | Memory-ack incarnation changes decided by this partition's replica as view-change collector since start (`0` on single-node or `MemoryAcks::Off` partitions). | Inspect `last_incarnation_changes` in `/healthz` (`zr-ctl health`) and runtime logs for `boundary` and lost span. |
| `zr_partition_incarnation_changes_auto_total` | counter | changes | Incarnation changes decided automatically (`OnLoss::Automatic`, all `n` members anchored, outside `incarnation_auto_window_ms`) by this partition's replica. | Correlate with simultaneous restart or power-loss events. |
| `zr_partition_incarnation_changes_operator_total` | counter | changes | Incarnation changes decided under an operator `accept-loss` quorum (`POST /admin/accept-loss`) by this partition's replica. | Audit operator loss-waiver invocation and reconcile positions above `boundary`. |
| `zr_partition_dir_sync_retries_total` | counter | retries | Single-batch directory-sync failures rewritten once via `doubt.mark` and a fresh `.part` file on this partition's replica log store (D835). | Non-zero signals transient directory-sync faults; inspect kernel logs, mount state, and drive health before a second failure halts the partition. |

### Follower lag Prometheus families

Emitted only when at least one partition has followers. All 5 carry labels
`partition="<id>",kind="<snapshot|view|sink|blob_pins>",follower="<name>"`.

| Metric | Type | Unit | Meaning | Action when elevated |
|---|---|---|---|---|
| `zr_follower_lag_records` | gauge | records | Durable records behind the partition log tip. | Investigate slow disk, view projection cost, or downstream sink backpressure. |
| `zr_follower_lag_bytes` | gauge | bytes | Whole log-file bytes holding unread durable records (`0` when caught up). Omitted when no follower's log reader reports byte size. | Watch against free disk space and `max_follower_lag_bytes`. |
| `zr_follower_since_progress_milliseconds` | gauge | milliseconds | Milliseconds since the follower last made progress. | Ignore when `zr_follower_lag_records == 0`; investigate when `> 0`. |
| `zr_follower_slow` | gauge | bool (`0`/`1`) | `1` while no progress for at least `follower_slow_after` (default `30 s`) with durable records ahead; `0` otherwise. | Follow [Failing or lagging follower or sink](#failing-or-lagging-follower-or-sink). |
| `zr_follower_cut` | gauge | bool (`0`/`1`) | `1` once a sink passed `max_follower_lag_bytes` or a view passed `max_view_lag_bytes` / `default_view_lag_bytes` and stopped holding the log back; `0` otherwise. | Reseed (`SinkEvent::ReseedRequired`), rebuild (`zr-ctl rebuild-view`), or drop the follower. |

### Replication group Prometheus families

Emitted only on replication-group nodes holding active partitions.

| Metric | Type | Labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_group_role` | gauge | `partition` | enum (`0`–`4`) | Current replica role (`0=stopped`, `1=recovering`, `2=view_change`, `3=backup`, `4=primary`). | Sustained `1` or `2` indicates lost quorum, stalled recovery, or election churn. |
| `zr_group_view` | gauge | `partition` | view | Current VSR view number on this replica. | Rapid growth signals repeated elections or unstable links. |
| `zr_group_commit_lsn` | gauge | `partition` | LSN | Last position known committed (`primary_commit_hint` on backups). | Compare against `zr_partition_durable_lsn` for replication apply lag. |
| `zr_group_replica_lag_records` | gauge | `partition` | records | Records behind known group commit not yet durable locally (`0` on primary when caught up). | Investigate slow local disk, peer bandwidth, or pending snapshot install. |
| `zr_group_member_ack_lsn` | gauge | `partition`, `member` | LSN | Primary's latest acknowledged LSN for each voting member (emitted on the primary only). | Alert on a single member falling far behind the group commit point. |

### Latency Prometheus families

Backed by one lock-free 1,920-bucket `AtomicHistogram` per partition thread and
per edge thread (exact below 64 ns, ~3% resolution above, zero hot-path
allocations or locks). Quantile gauges emit labels `quantile="0.5"`,
`quantile="0.99"`, and `quantile="0.999"`. Values are cumulative since process
start in integer nanoseconds.

- **Command latency** measures caller `Request::Command` from arrival at the
  partition thread to answer release (excluding queries, signals,
  subscriptions, timer commands, and queue-full refusals; group backups include
  `NotLeader` refusals they answer).
- **Request latency** measures answered protocol requests from first byte read
  to last byte accepted by the socket (HTTP/1.1 requests; HTTP/2 and HTTP/3
  streams; native `Message`/batch entries/`StoreBlob`/`LoadBlob`; MQTT QoS 1
  `PUBLISH`, `SUBSCRIBE`, `UNSUBSCRIBE`; SMTP command lines and `DATA` bodies;
  excluding heartbeats, greetings, control frames, and unsolicited pushes).

| Metric | Type | Labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_partition_command_latency_samples_total` | counter | `partition` | commands | Commands recorded in this partition's latency histogram. | Verify parity with answered commands per partition. |
| `zr_partition_command_latency_nanoseconds` | gauge | `partition`, `quantile` | nanoseconds | Command latency quantiles (`0.5`, `0.99`, `0.999`) for one partition. | Compare against storage fsync/quorum RTT and core pinning ([TUNING.md](TUNING.md)). |
| `zr_partition_command_latency_max_nanoseconds` | gauge | `partition` | nanoseconds | Maximum command latency observed on this partition since start. | Correlate with disk stalls, resubmits, or host scheduling pauses. |
| `zr_command_latency_samples_total` | counter | none | commands | Merged command samples across all partitions. | Equals sum of `zr_partition_command_latency_samples_total`. |
| `zr_command_latency_nanoseconds` | gauge | `quantile` | nanoseconds | Merged server-wide command latency quantiles (`0.5`, `0.99`, `0.999`). | Drill down to per-partition gauges to isolate one hot or stalled partition. |
| `zr_command_latency_max_nanoseconds` | gauge | none | nanoseconds | Maximum command latency across all partitions since start. | Drill down to per-partition max. |
| `zr_edge_request_latency_samples_total` | counter | `edge` | requests | Answered requests recorded in this edge's latency histogram. | Watch balance across edges (`SO_REUSEPORT` skew). |
| `zr_edge_request_latency_nanoseconds` | gauge | `edge`, `quantile` | nanoseconds | Request latency quantiles (`0.5`, `0.99`, `0.999`) for one edge. | Compare with command latency to separate network/TLS/client-read stalls from disk/engine latency. |
| `zr_edge_request_latency_max_nanoseconds` | gauge | `edge` | nanoseconds | Maximum request latency observed on this edge since start. | Check slow clients, socket backpressure, or large blob transfers. |
| `zr_request_latency_samples_total` | counter | none | requests | Merged answered request samples across all edges. | Equals sum of `zr_edge_request_latency_samples_total`. |
| `zr_request_latency_nanoseconds` | gauge | `quantile` | nanoseconds | Merged server-wide request latency quantiles (`0.5`, `0.99`, `0.999`). | Compare against SLO and drill down per edge. |
| `zr_request_latency_max_nanoseconds` | gauge | none | nanoseconds | Maximum request latency across all edges since start. | Drill down per edge. |

### Edge Prometheus families

All 12 families carry label `edge="<id>"`. Where labeled with `protocol`, all 8
protocol values are emitted: `h1`, `h2`, `h3`, `ws`, `zr1`, `mqtt`, `smtp`,
`smtps` (`smtp` includes STARTTLS upgrades; `ws` requests count under `ws`
rather than the underlying HTTP carrier, while open WebSockets count under both
`ws` and their HTTP carrier).

| Metric | Type | Extra labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_edge_connections` | gauge | none | connections | Connections currently held by the edge (TCP + HTTP/3, including handshakes). Bounded by `ServerConfig::max_connections` (default `100,000` per edge). Resets to `0` if edge dies. | Scale edges, raise `max_connections` (and `RLIMIT_NOFILE`), or check connection leaks. |
| `zr_edge_open` | gauge | `protocol` | connections | Open connections that have chosen a protocol (excludes in-progress TCP TLS handshakes). Resets to `0` if edge dies. | Track protocol mix and connection imbalance across edges. |
| `zr_edge_requests_total` | counter | `protocol` | requests | Messages and blob requests routed by the gateway on this edge, by protocol. Sums across protocols to `zr_gateway_routed_total`. | Normal traffic breakdown. |
| `zr_edge_address_refused_total` | counter | none | connections | Connections immediately closed because their address hit `ServerConfig::max_connections_per_address` (IPv4 host or IPv6 `/64`). | Expected under per-IP abuse; unset or raise limit if clients arrive through shared proxies. |
| `zr_edge_udp_read_errors_total` | counter | none | errors | Failed UDP socket reads on this edge. | Occasional errors reflect remote ICMP; sustained rise triggers `/healthz` `udp` degraded entry. |
| `zr_edge_closed_at_limit_total` | counter | none | connections | TCP connections dropped immediately with no reply because the edge hit `max_connections` or had no free slot (HTTP/3 refusals are handled inside QUIC). | Add edges, increase `max_connections`, or shed abusive clients. |
| `zr_edge_accept_errors_total` | counter | none | attempts | Failed `accept` attempts (including retries every `10 ms` and pending network errors like `EPROTO`) and accepted sockets that failed registration. | Check `EMFILE`/`ENFILE` (`ulimit -n`) and kernel memory immediately. |
| `zr_edge_steering_dropped_total` | counter | none | datagrams | Migrated HTTP/3 datagrams belonging to another edge dropped instead of forwarded (queue full, target edge stopped, or oversize datagram). QUIC retransmits. | Check inter-edge load, dead edges, and client NAT churn. |
| `zr_edge_closed_untrusted_total` | counter | none | connections | Open client connections closed after a TLS reload because new client roots or CRLs rejected their client certificate. | Expected after revoking a client certificate; verify reload intent if unexpected. |
| `zr_edge_connection_panics_total` | counter | none | panics | Per-connection panics caught and isolated inside an edge or partition resident (closing only the offending connection, leaving sibling connections and listeners running; D798). | Inspect logs for the panicking carrier, binding, or check; investigate if rising. |
| `zr_edge_link_bytes` | gauge | none | bytes | Bytes currently held in TCP link buffers and outbound link staging across connections on this edge, bounded for unpooled links by `ServerConfig::link_memory` / `ServerConfig::link_cap()` (D799). | Watch for slow-reading clients; raise `link_memory` or tighten client timeouts if pinned at cap. |
| `zr_edge_died_total` | counter | none | `0` or `1` | `1` once the edge thread died from a panic or failed poll (never restarts). | Page immediately; inspect `/healthz` `dead_edges` and restart server. |

### Gateway Prometheus families

All 3 families carry label `edge="<id>"`.

| Metric | Type | Extra labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_gateway_routed_total` | counter | none | requests | Messages and blob requests handed from the gateway to partitions/blob workers. | Normal traffic indicator. |
| `zr_gateway_refused_total` | counter | `reason` | requests | Requests refused by the gateway. `reason` is one of `too_large` (size limit), `too_early` (unsafe TLS 0-RTT early data), `bookkeeping` (per-connection in-flight/subscription table limits), `checks` (auth/ACL/rate-limit/tenant check), or `backend` (full partition queue or undecodable application message). | Break down by `reason`: `checks` signals expired/revoked credentials or rate limits; `backend` signals overload or bad client encoding; `too_early` signals non-idempotent 0-RTT retries. |
| `zr_gateway_dropped_total` | counter | none | pushes | Pushes and notices dropped because their subscription was no longer known on the edge. | Small counts occur on unsubscribe races; sustained high rates warrant inspecting client churn. |

### Memory budget Prometheus families

Server-wide across all edges (default `ServerConfig::memory_budget` is `1 GiB`;
default `memory_reserve`, which input still arriving may not take, is a quarter
of it, `256 MiB`; default `connection_share` is `largest_frame`, `64 MiB` with
defaults).

| Metric | Type | Extra labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_memory_held_bytes` | gauge | none | bytes | Bytes currently held against the memory budget: arriving bodies and the request heads kept with them, frames, packets and messages still arriving, MQTT session names and filters, subscription keys, queued output and link buffers, what QUIC may hold for each HTTP/3 client and each stream it has open, plus the full `buffer_pool` reservation when enabled (docs/SIZING.md, "What `memory_budget` counts"). | Watch proximity to `zr_memory_budget_bytes`; check for slow readers or large uploads. |
| `zr_memory_budget_bytes` | gauge | none | bytes | Configured total memory budget (`ServerConfig::memory_budget`). Omitted when unlimited. | Adjust alongside host RAM and `buffer_pool` sizing. |
| `zr_memory_refused_total` | counter | `reason` | refusals | Refusals for lack of memory: `budget` (global budget full, or for input still arriving, no more than `memory_reserve` left; HTTP/3 clients and streams refused for want of room count here too), `share` (single connection hit `connection_share`, or HTTP/3 clients and streams past `quic_memory`), `replies` (`Budget::admit_reply` refused to queue a native reply that did not fit the connection share or budget in `WireCarrier::queue`, answering that request alone with `Refused(Overloaded)` while keeping the connection open). | For `budget`, raise `memory_budget` or reduce slow-client limits; while `zr_memory_held_bytes` stays near `zr_memory_budget_bytes` less `memory_reserve`, many clients hold bodies open: see below; for `share`, raise `connection_share` for bindings with large bodies, or `quic_memory` for many HTTP/3 clients; for `replies`, inspect slow consumers. |

A request body that arrives in pieces is kept only for a caller the
gateway's `Authenticate`, `Tenant` and `Authorize` checks let through by the
request's head. A caller they refuse there is answered at once (401 for a
missing credential), holds none of the body, and is counted in
`zr_gateway_refused_total{reason="checks"}`. The same holds for the blob of a
native `STORE_BLOB`, judged by its request id and credential: the rest of the
frame is read and thrown away, and the request refused when the frame ends.
With no such check installed, any client may hold bodies up to
`connection_share`. Bodies, frames and messages still arriving never take
`memory_reserve`, so subscriptions, requests that arrive whole and answers
still find room however many clients hold bodies open; uploads in pieces
are what is refused, 503, once input has taken the rest of the budget. On
HTTP/3, new clients and new streams are charged as input as well, so they
are refused then too, and also once they have taken `quic_memory`, half of
what input may take by default, which keeps the rest for the other
protocols (docs/SIZING.md, "QUIC memory"). On a public listener, also set
`max_connections_per_address`.

Output that waits for a slow client is given up once the client takes it
more slowly than its connection's holdings could drain within the
carrier's `drain_time` (`h1`, `h2`, `h3`, `wire`, `mqtt` and `smtp`, `600 s`
each), or than `min_rate`, whichever is faster. A `zr_memory_held_bytes` that stays high with few requests in
flight points at slow readers; lower `drain_time` to give them up sooner.

### TLS and peer link Prometheus families

Conditionally emitted by `render_tls` when the corresponding TLS configuration
is active.

| Metric | Type | Labels | Unit | Meaning | Action when elevated / low |
|---|---|---|---|---|---|
| `zr_tls_certificate_days_left` | gauge | `scope` (`"public"` or `"peer"`) | days (float, `.3`) | Days until the active leaf certificate expires (negative once expired). | Alert well before zero (e.g., `< 14` days warning, `< 3` days critical) and run `zr-ctl reload-tls`. |
| `zr_tls_crl_next_update_seconds` | gauge | `scope` (`"clients"` or `"peer"`) | seconds (signed integer) | Seconds until the earliest `nextUpdate` of active CRLs (negative once stale). | Alert before zero — stale CRLs fail closed by default unless `allow_stale_crls(true)`. Refresh CRL file and reload. |
| `zr_peer_links_closed_untrusted_total` | counter | none | links | Open replication peer links closed by a reload because their peer certificate failed new authority or CRL checks. | Expected after revoking a compromised replica; verify quorum stays intact. |

### Storage watermark Prometheus families

Conditionally emitted by `render_storage_watermark` when
`RuntimeConfig::storage_watermark` (`Builder::storage_watermark`) is enabled.

| Metric | Type | Labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_storage_watermark_level` | gauge | none | enum (`0`/`1`/`2`) | Current storage watermark level: `0` (`Normal`, `< warn_pct`), `1` (`Warn`, `warn_pct..shed_pct`), `2` (`Shed`, `>= shed_pct`). | Alert at `1` (`Warn`); page immediately at `2` (`Shed`). |
| `zr_storage_watermark_used_bytes` | gauge | none | bytes | Most recently observed storage occupancy in bytes. | Compare against `zr_storage_watermark_total_bytes` and follower lag retention. |
| `zr_storage_watermark_total_bytes` | gauge | none | bytes | Configured storage quota or filesystem capacity in bytes. | Reference denominator for capacity planning. |
| `zr_storage_watermark_usage_percent` | gauge | none | percent (`0..=100`) | Most recently observed storage utilization percentage. | Provision capacity or prune retained data before reaching `shed_pct` (`90%`). |
| `zr_storage_watermark_warn_transitions_total` | counter | none | transitions | Transitions into `StorageWatermarkLevel::Warn`. | Check cached-blob churn and `evict_target_pct` (`70%` default). |
| `zr_storage_watermark_shed_transitions_total` | counter | none | transitions | Transitions into `StorageWatermarkLevel::Shed`. | Investigate disk pressure; external client writes were shed to protect consensus/WAL headroom. |
| `zr_storage_watermark_recovery_transitions_total` | counter | none | transitions | Downward transitions out of `Shed` or `Warn` once usage dropped by `hysteresis_pct` (`2%` default). | Confirms automatic eviction, log release, or operator cleanup recovered disk headroom. |
| `zr_storage_watermark_shed_total` | counter | none | writes | External client commands and client blob uploads refused with `RefusalCode::Overloaded` at or above `shed_pct`. | Reclaim disk space (check cut/lagging followers, archives, or volume size) so usage drops below `88%`. |
| `zr_storage_watermark_evictions_total` | counter | none | passes | Cached-blob eviction passes triggered on `Warn`/`Shed` transitions that evicted at least one blob. | Normal under cache pressure; zero while `level >= 1` means no evictable cached blobs remain. |
| `zr_storage_watermark_reclaimed_bytes_total` | counter | none | bytes | Cumulative bytes reclaimed on disk by watermark cached-blob eviction passes. | Compare against `zr_storage_watermark_used_bytes` to verify cache eviction effectiveness. |

### Archive Prometheus families

Conditionally emitted by `render_archive` when per-partition archiving
(`GroupConfig::with_archive`) is enabled on the runtime.

| Metric | Type | Labels | Unit | Meaning | Action when elevated |
|---|---|---|---|---|---|
| `zr_archive_local_bytes` | gauge | `partition` | bytes | Total encoded bytes of closed local `.zra` archive segments retained on disk (`ArchiveFollowerStats::local_bytes`). | Alert at `>= 80%` of `zr_archive_local_max_bytes` (`Degraded`); page before `95%` (`Full`). |
| `zr_archive_local_max_bytes` | gauge | `partition` | bytes | Configured local byte bound (`archive_local_max`, `ArchiveFollowerStats::local_max_bytes`). | Reference denominator; raise on rolling restart or configure a `SecondCopy` for automatic eviction. |
| `zr_archive_overloaded` | gauge | `partition` | boolean (`0`/`1`) | `1` while this primary partition refuses new commands with `RefusalCode::Overloaded` (`detail = "archive"`), `0` otherwise. | Follow [Partition archive full or refusing writes](#partition-archive-full-or-refusing-writes). |
| `zr_archive_segments_closed_total` | counter | `partition` | segments | Closed archive segments durably committed to `manifest.zrm`. | Tracks archive segment cutting throughput. |
| `zr_archive_segments_evicted_total` | counter | `partition` | segments | Remote-verified closed archive segments evicted locally after `SecondCopy` read-back verification. | Confirms second-copy offloading is reclaiming local archive disk space once usage reaches `80%`. |

### In-process stats structs

Embedded callers access additional counters not emitted on `GET /metrics`:

- **`PartitionStats`** (`Handle::stats` / `Handle::stats_with_latency`, `D452` /
  runtime stats): `engine` (`EngineStats`), `queued`, `queue_capacity`,
  `queue_refused`, `group` (`Option<Box<GroupStats>>`), `scrub_passes` (sealed-segment
  scrub passes completed since start), `scrub_bytes` (log bytes verified by scrub),
  `scrub_damage`, `stalls`, `resubmits`, `resubmit_pause` (`Duration`),
  `followers` (`Vec<FollowerLag>`), `latency` (`Latency`).
- **`EngineStats`** (`PartitionStats::engine`): in addition to the fields on
  `/metrics` (`commands`, `accepted`, `rejected`, `duplicates`, `queries`,
  `signals`, `refused`, `records`, `batches`, `pushes`, `lagged`,
  `catch_up_damaged`, `timers_fired`, `timers_dropped`, `waiting`,
  `subscriptions`, `remembered`, `timers`, `assigned`, `durable`, `stopped`),
  it exposes:
  - Shared-flush gather counters: `gathers`, `gather_timeouts`.
  - Application-table cache and loader counters: `misses`, `direct_reads`,
    `loads`, `loads_dropped` (read below version `R` and retried),
    `table_refusals`, `evicted`, `limit_breaches`, `limit_rebuilds`,
    `window_nanos`, `parked`.
  - Timer, per-key subscription limit, and publish topic counters:
    `timer_retries`, `timers_stuck`, `key_subscription_refusals`,
    `timer_refusals`, `publish_topic_mismatches` (items dropped when a
    published topic's placement key does not match the command's placement key
    byte for byte), `max_timers`, `max_timer_bytes`.
- **`EdgeStats`** (`Server::edge_stats`): `gateway` (`GatewayStats`: `routed`,
  `too_large`, `too_early`, `bookkeeping`, `checks`, `backend`, `dropped`),
  `connections`, `address_refused`, `udp_read_errors`, `dead`, `protocols`
  (`Vec<ProtocolStats>`: `name`, `open`, `requests`), `closed_at_limit`,
  `accept_errors`, `steering_dropped`, `closed_untrusted`, `connection_panics`
  (connections dropped after catching a per-connection panic; preserved if the
  edge later dies; D798), `link_bytes` (bytes currently held in TCP transport
  links on this edge, both pooled and unpooled; resets to `0` if the edge dies;
  D799), `latency` (`Latency`), plus fixed-block TCP buffer pool figures
  (in-process only, `0` when `ServerConfig::buffer_pool == 0`):
  - `pool_blocks_in_use`: 16 KiB blocks currently borrowed (resets to `0` if edge dies).
  - `pool_blocks_peak`: high-water mark of borrowed blocks since start.
  - `pool_read_pauses`: times readable TCP sockets paused waiting for a free block; raise `buffer_pool` if sustained.
- **`Refused`** (`Budget::refused`): `full` (emitted as `reason="budget"`),
  `share`, `replies`.
- **`GroupStats`** (`PartitionStats::group`, replicated partitions only):
  - `disk` (`DiskStats`): `appends`, `append_calls` (`DiskCalls`), `append`
    (`Times`), `steps`, `unplaced`, `others`, `other_calls` (`DiskCalls`),
    `other` (`Times`), `reader_lists`, `uncopied` (starts that lacked disk room
    to copy the last batch file — non-zero indicates disk-full start recovery),
    `retried` (single-batch directory-sync failures rewritten once via
    `doubt.mark` and a fresh `.part` file, D835),
    `segments` (segment-backed replica log counters; all zero on per-batch files).
  - `DiskCalls`: `creates`, `writes`, `file_syncs`, `dir_syncs`, `write_syncs`,
    `prepares`, `lists`, `durable_writes`.
  - `segments` (`SegmentDiskStats`): `frame_writes`, `frames`, `marks_at_head`,
    `marks_alone`, `waited_for_segment`, `prepared`, `append_syncs`,
    `start_steps`, `park_entries`, `park_bytes`, `park_oldest_age`,
    `write_through_bytes`, `segments_zeroed`, `segments_reused`,
    `durable_writes`, `direct_writes`, `data_syncs`, `dir_syncs`,
    `append_dir_syncs`, `grouped_batches`, `groups_submitted`, `shared_marks`,
    `max_group_size`, `step_waits`.
  - `hand` (`HandOffs`): `rounds`, `sent`, `unsent` (peer queue full),
    `delivered`, `undelivered` (partition inbox full), `woken_by_readers`,
    `disk_given`, `disk_woken`, `disk_done`, `woken_by_disk`, `sleeps` (`0` in
    `Profile::Latency`), `disk_queue`, `disk_wake`, `done_wait`, `wake`.
  - Incarnation counters (`u64`): `incarnation_changes`,
    `incarnation_changes_auto`, and `incarnation_changes_operator` (decided by
    this replica as view-change collector when `MemoryAcks::On` recovers across
    unsynced memory loss).
- **`LinkStats`** (`TcpLinks::stats` / `TlsLinks::stats`): `sent`, `received`,
  `dropped`, `stale` (messages dropped after link peer protocol version changed),
  `connects`, `failed`, `refused`, `refused_per_address`, `abandoned`,
  `misplaced` (peer partition count or routing seed mismatch),
  `taken_into_reserve`, `inbound`, `inbound_unproven`, `versions_refused` (no
  common peer protocol version), `skipped` (unknown node-level frame kinds or
  zero-length frames), `direct_send_attempts` (messages checked on the caller's
  non-blocking direct-send path when `LinkConfig::direct_send` is enabled),
  `direct_send_hits` (written completely and flushed without handing off to the
  peer's sender thread), `direct_send_partial` (partial socket write or buffered
  stream flush handed to the head of the sender thread ahead of queued frames),
  `direct_send_fallbacks` (messages not written directly: queued on fallback or
  dropped on fatal write error), `direct_send_contended` (subset of fallbacks
  where the peer's write lock was held), `direct_send_queued` (subset of
  fallbacks where the outbound queue was non-empty, the sender thread held
  popped messages, or a partial direct write/flush was still pending),
  `reader_wakes_coalesced` (duplicate partition wakes avoided by waking each
  destination partition at most once per socket read batch), `busy_poll_applied`
  (peer sockets where a non-zero `LinkConfig::busy_poll_us` `SO_BUSY_POLL`
  option succeeded), `busy_poll_unset` (peer sockets where a non-zero
  `SO_BUSY_POLL` option was refused by the kernel or unsupported on the host;
  does not refuse connections or stop the node), `rdma_peers` (peers currently
  carrying replication traffic over an active RDMA session), `rdma_sent` (of
  `sent`, messages posted over RDMA queue pairs), `rdma_received` (of
  `received`, messages delivered from RDMA queue pairs), `rdma_switches`
  (traffic-path switches from TCP to RDMA across all peers), `rdma_fallbacks`
  (RDMA session fallbacks back to TCP across all peers), `rdma_resent`
  (unconfirmed RDMA messages re-queued on TCP after a session fallback),
  `rdma_lost` (of `dropped`, unconfirmed RDMA messages dropped when a fallback
  hand-over timed out or the peer restarted), `rdma_required_unmet` (times a
  peer failed or stayed off RDMA while `RdmaMode::On` was configured). RDMA
  is off by default (D591): these stay 0 unless `LinkConfig::rdma.mode` is set
  to `RdmaMode::Auto` or `RdmaMode::On`.
- **`TenantUse`** (`BlobStore::tenant_use(tenant)` -> `Option<TenantUse>`,
  `FileBlobStore::tenant_use(tenant)` -> `TenantUse`): `staged`, `staged_bytes`,
  `added_bytes`. Tenants are keyed by 32-byte HMAC so they are not enumerated
  into `/metrics`.
- **`DeltaSyncStats`** (`DeltaSyncSession::stats`, for an application that
  drives delta sync itself; no program of the project does yet): besides the
  record, batch and refusal counts,
  - `cursors_unproven`: batch cursors that went past the records the session
    holds of their origin. The session's own cursor for an origin says how
    far it holds every record of that origin, whichever peer sent them: a
    record moves it only when it is the next one, and a batch cursor only
    over records the session holds, or all the way for the sender's own
    origin. The sender's own cursor holds for every scope on a link that
    carries every scope the session syncs; on a narrower link it holds for
    that link's scope only: the session still takes the origin's records
    of other scopes from other peers, and tells peers of other scopes only
    how far it held every record of the origin before, so a hub's cursor
    for an edge that syncs one key scope reaches the edge's last record of
    that scope, and the edge is not sent its wave again when it connects
    again. The part of any other cursor past that is kept for the sender's
    link and told back to that sender only, so another peer is still asked
    for the origin's records, and so is a peer of another scope. After a
    restart, what a narrower link said is gone, and the session's cursor
    for its origin stops at the first record of another scope until that
    origin says it again. It rises in normal use when
    a sender's compactor removes records of an origin from a wave, and for
    an origin whose records come through a peer that is not that origin and
    that writes records outside the session's scope; a
    steady rise from one peer for origins it has no records of means that
    peer sends cursors it cannot back. A record that comes again through
    another peer after the duplicate set (`DeltaSyncConfig::dedup_capacity`)
    has let it go is committed again if the session's own cursor stopped
    below it, which last-write-wins settles. A hello that agrees another
    scope with a peer clears what that peer said of its cursors.
  - `peer_cursors_dropped`: cursors dropped because the maps the session
    keeps for one peer already held `DeltaSyncConfig::max_peer_cursors`
    origins (default 65,536), or the maps of all peers together
    `DeltaSyncConfig::max_peer_cursors_total` cursors (default 1,048,576).
    While it rises, the session goes on sending that peer records of the
    origins it could not note, which the peer drops as duplicates: set the
    limits above the number of origins the peers hold, and the total above
    the number of peers times that.
  `DeltaSyncSession::reset_peer_cursors` forgets what one peer has said of
  its cursors, for a peer restored from an older copy or one whose cursors
  were wrong; the maps only move forward otherwise.
  - `clock_drift_refused`: hellos, batches and acknowledgements that held a
    timestamp further ahead of the local wall time than
    `DeltaSyncConfig::max_clock_drift_us` (default 300,000,000, five
    minutes), and records the application appended with
    `DeltaSyncSession::append_local_record` or restored with
    `DeltaSyncSession::restore_committed_record` stamped that far ahead of
    the wall time it passed. The hello or the batch was refused with
    `BadMessage`, with the timestamp, the bound and the local time in the
    detail, the appended record was not kept, the restored record was kept,
    and the session's clock did not move. A restored record that counts
    here comes from a log written under a clock that ran ahead, or is
    restored while the local wall clock is behind: restore once the clock
    is right. It rises when a peer's wall clock runs
    ahead, or the local one runs behind: correct the clock, and connect the
    peer again. A record a peer wrote while its clock was ahead is refused
    until the local time comes within the bound of the record's timestamp;
    to take it sooner, raise the bound for that time. Timestamps in the
    past are never refused, so a peer that was offline for any length of
    time syncs as before. `u64::MAX` sets no bound: one peer with a clock
    far ahead then moves the clock of every session it reaches, and its
    writes win over later ones.
  A session may hold cursors for any number of origins. One message carries
  at most 4,096 cursors (`MAX_DELTA_BATCH_CURSORS`), so a session that holds
  more tells a peer the cursors of the origins that peer has just sent
  first and the others in turn over the following messages, and a wave that
  closes with more cursors than one batch holds ends with batches of
  cursors only. After a restart of a session with more than 8,192 origins,
  a peer may be sent records of the origins it has not yet been told of
  once more; it drops them as duplicates. Nothing removes an origin's
  cursor from a session, so the session keeps its own cursors for at most
  `DeltaSyncConfig::max_origins` origins besides its own (default 65,536,
  about 100 bytes each, so about 6.5 MB), and state for at most
  `DeltaSyncConfig::max_peers` peers (default 1,024). Each peer's two cursor
  maps hold at most `max_peer_cursors` origins each, and the maps of all
  peers together at most `DeltaSyncConfig::max_peer_cursors_total` cursors
  (default 1,048,576). A cursor kept for a peer takes about 100 to 150
  bytes (measured on Linux x86-64: 98 bytes each in large maps filled in no
  order, 122 in maps filled in order, 141 in maps of 16), so at the
  defaults what peers can make one session keep in cursors is at most about
  150 MiB, whatever they send, besides the session's own cursors. Without
  the total, 1,024 peers × 2 maps × 65,536 origins would have allowed some
  13 GB.
  - `origin_cursors_dropped`: times a cursor of an origin past
    `max_origins` was not kept as the session's own, once for each record
    and once for each batch cursor of it. The records are still taken, and
    the batch cursor is kept for the link it came on and told back to that
    sender, so that sender does not send them again; another peer is not
    told the session holds them and may send them once more. A steady rise
    means more origins write than the limit allows: raise it.
  - `peers_refused`: hellos and refusals from peers the session did not
    know once it kept `max_peers` peers. Such a hello is refused with
    `Overloaded`. `DeltaSyncSession::forget_peer` frees the place of a peer
    gone for good; `DeltaSyncSession::connect_peer` adds a peer whatever the
    limit.
  - `own_origin_refused`: records a peer sent of this node's own origin
    that the session did not hold. They are not taken: only this node
    writes its own records, and taking one would give away the sequence of
    a later local record, which peers would then drop as a duplicate. A
    record of its own that the session holds, sent back by a peer, is a
    duplicate as before. Any rise means a peer sends records it says this
    node wrote. A node that lost its log does not get its own records or
    its sequence back from peers: restore the log with
    `DeltaSyncSession::restore_committed_record` before it writes again.

---

## Refusal codes and startup error codes

A **refusal** (`RefusalCode`) comes from the gateway or engine before the
application sees the message. It differs from an application **rejection**,
where `decide` ran and returned an application-level denial.

Each `Refusal` carries `code`, `retry_after_ms` (`0` means no hint), `detail`
(human-readable, never parsed by clients), and optional structured fields:
`leader` (`NotLeader`), `incarnation` (`PositionLost`, `NotCaughtUp`), and
`boundary` (`PositionLost`, `Damaged`).

Over HTTP, error bodies are JSON `{"error":"<lowercase>","detail":"..."}`. Any
refusal carrying a non-zero `retry_after_ms` adds `retry-after` (rounded up to
whole seconds, at least `1`) and `zr-retry-after-ms` (exact milliseconds).

Byte `0` is never a refusal code. Free bytes `19..=254` decode as `Unknown`
(`255`) so older clients safely handle codes introduced by newer servers
(D303).

### `RefusalCode` registry

| Code | Name | HTTP error | HTTP status | Extra HTTP headers | Since | Meaning | Client / operator action |
|---:|---|---|---:|---|---|---|---|
| `1` | `Overloaded` | `overloaded` | `503` | `retry-after`, `zr-retry-after-ms` | `0.2.0` | Queue, per-port/per-tenant share, memory budget, staged-blob limit, storage `Shed` watermark, or primary partition `archive` (`>= 95%` of `archive_local_max` or stopped archive follower, `detail = "archive"`) is full (or replica log reached `max_batches`). | Client: retry after `retry_after_ms` with jitter (keep same idempotency key for commands). Operator: check `zr_partition_queued`, `zr_partition_queue_refused_total`, `zr_memory_refused_total`, `zr_storage_watermark_level`, `zr_archive_local_bytes` / `zr_archive_local_max_bytes` / `zr_archive_overloaded`, and blob staging bounds; for `detail = "archive"`, follow [Partition archive full or refusing writes](#partition-archive-full-or-refusing-writes). |
| `2` | `Stopped` | `stopped` | `503` | — | `0.2.0` | Partition halted after a storage error or panic. In-flight commands have unknown outcome. | Client: retry commands with the **same** idempotency key once recovered (or on new primary). Operator: follow [Partition halted after a failed write or sync](#partition-halted-after-a-failed-write-or-sync). |
| `3` | `Unauthorized` | `unauthorized` | `401` | `www-authenticate: Bearer` | `0.2.0` | No valid credential presented (missing, expired, wrong audience, invalid signature, unknown/retired key id, or revoked token). | Client: refresh token or present valid client certificate. Operator: verify `rotate-token-keys`, clock skew, `TokenAuth::audience`, and revocations. |
| `4` | `Forbidden` | `forbidden` | `403` | — | `0.2.0` | Authenticated caller lacks permission, or admin/origin rule disallowed the request (`Origin` header or missing `x-zr-admin`). | Client: do not retry unchanged. Operator: inspect ACL rules, `origin_policy`, or admin request headers. |
| `5` | `TooLarge` | `toolarge` | `413` | — | `0.2.0` | Message, frame, blob, or admin request body exceeded configured limit (e.g., `max_blob`, gateway `Limits`, or `0`-byte limit on reload endpoints). | Client: split or shrink payload; do not retry unchanged. Operator: check `zr_gateway_refused_total{reason="too_large"}` and limit configuration. |
| `6` | `BadMessage` | `badmessage` | `400` | — | `0.2.0` | Message could not be decoded, or read-after-position named a position the key does not have (same generic text across partitions/tenants to avoid leaking tenant placement). | Client: fix encoding or position; do not retry unchanged. |
| `7` | `TooEarly` | `tooearly` | `425` | — | `0.2.0` | Non-idempotent message or admin `POST` arrived as TLS 0-RTT early data. | Client: retry after TLS handshake completes (not in early data). |
| `8` | `RateLimited` | `ratelimited` | `429` | `retry-after` | `0.2.0` | Caller exceeded its configured rate limit. | Client: back off for `retry-after` before retrying. Operator: review rate limits or abusive callers. |
| `9` | `NotFound` | `notfound` | `404` | — | `0.2.0` | Named resource, route, or blob does not exist (also returned under `BlobScope::TenantKeyed` for another tenant's blob or unkeyed SHA-256). | Client: verify id/route; do not retry unless expecting eventual upload/creation. |
| `10` | `Unsupported` | `unsupported` | `501` | — | `0.2.0` | Operation or capability is not supported here (for example, sending a mark to a peer that did not negotiate `CAP_MARKS`). | Client: check negotiated capabilities and server version. |
| `11` | `ShuttingDown` | `shuttingdown` | `503` | — | `0.2.0` | Server is draining for shutdown; the refused request did not run. | Client: reconnect to another node or retry after failover/restart with same idempotency key. |
| `12` | `Internal` | `internal` | `500` | — | `0.2.0` | Bug or unexpected internal condition inside the server. | Client: retry with caution using idempotency key. Operator: capture logs/health/metrics and investigate server panic or invariant error. |
| `13` | `NotLeader` | `notleader` | `503` | `zr-leader` (when known; D305) | `0.3.0` | Target replica is not the primary of its replication group. `leader` names the primary replica id when known. Commands already waiting at step-down may or may not have committed. | Client: redirect to replica `leader` using the same idempotency key. Operator: normal during elections/failover; persistent `leader: None` indicates lost quorum. |
| `14` | `PositionLost` | `positionlost` | `500` | — | `0.3.0` | Position belongs to an earlier log incarnation above that incarnation's kept `boundary` (`incarnation` and `boundary` populated). Never returned for a command; nothing was carried out. | Client: re-read state from current head and discard the lost position. Operator: inspect prior incarnation transition. |
| `15` | `NotCaughtUp` | `notcaughtup` | `500` | `retry-after`, `zr-retry-after-ms` (when non-zero) | `0.3.0` | Position belongs to a log incarnation this server has not reached yet (`incarnation` holds the server's current incarnation). Nothing was carried out. | Client: retry after `retry_after_ms` or send to a caught-up replica. Operator: check replication lag if persistent. |
| `16` | `Damaged` | `damaged` | `500` | — | `0.3.0` | Subscription catch-up hit a corrupt or undecodable log record at `boundary` (ends the subscription after delivering every item before `boundary`). Never returned for a command. Unlike `Lagged`, resubscribing before `boundary` hits the same damage. | Client: do not loop resubscribing at the same position; read current state once recovered. Operator: follow [Cold-segment scrubbing and snapshot-covered damage](#cold-segment-scrubbing-and-snapshot-covered-damage). |
| `17` | `Unavailable` | `unavailable` | `503` | `retry-after`, `zr-retry-after-ms` | `0.3.0` | Node cannot serve the request now; nothing was carried out. Raised when a token check runs on a node whose partition-0 revocation feed has gone stale (`1000 ms` hint), or when a write arrives while the partition is fenced read-only via `ReadOnlyFence` / `/admin/fence`. | Client: retry on another node or after the retry hint (or redirect to promoted DR target if fenced read-only). Operator: check `/admin/fence` or connectivity to partition 0's primary. |
| `18` | `Moved` | `moved` | `503` | — | `0.3.0` | Caller's key belongs to another partition (`partition` populated when the key is the caller's own; cross-tenant position lookups keep `BadMessage` without naming a partition). Sent only where `CAP_MOVED` is in use; other clients receive `Stopped` (code 2). Command outcome is unknown. | Client: follow redirect within the shared 3-hop bound (`NotLeader` + `Moved`) only when safe to repeat (queries, subscriptions, and commands with an idempotency key). |
| `255` | `Unknown` | `unknown` | `503` | — | `0.3.0` | Wire decoder fallback for any unrecognized non-zero byte (`19..=254`) from a newer peer; never emitted by this version itself (D303). | Client: treat as a transient refusal and retry cautiously; upgrade client library to match server. |

### Startup `RuntimeErrorCode` registry

Process-local codes returned when `Runtime` refuses to start (never sent on the
wire):

| Number | Variant | Meaning and action |
|---:|---|---|
| `1` | `Config` | Invalid `RuntimeConfig` (e.g., `stall_after < 10 ms`, `sink_poll == 0`, zero/unknown/view/unmeasurable `max_follower_lag_bytes`, `LeaderOnly` sink without lag cap in a group, `Latency` profile without `pin_from` or spare core, `max_batches < 2 * snapshot_every`). Fix configuration and restart. |
| `2` | `Storage` | Storage directory could not be opened, `partitions` metadata was missing or not a regular file beside existing runtime data (`p<NNNN>`, `runs`, `runs.tmp`), or `partitions` mismatched partition count, routing scheme, routing seed, or partition rule. Restore a missing `partitions` file from backup rather than recreating it; never change partition count, seed, or rule on existing data. |
| `3` | `Log` | A partition's log could not be opened (corruption, unsupported format version, `closed`/`settle` mismatch, legacy `.batch` file, or prepared segment above gap). Run `zr-ctl verify`. |
| `4` | `Partition` | Snapshot or log replay failed when rebuilding partition state, or a single-node view checkpoint is ahead of the end of its partition's log. Run `zr-ctl verify`; restore from backup or rebuild the view/replica. |
| `5` | `Behind` | A view or sink checkpoint is below the first record still retained by its partition's log. Rebuild, reseed, or drop the view/sink (D380). |
| `6` | `Thread` | OS refused to spawn a runtime thread. Check `RLIMIT_NPROC`, cgroup pids limit, and memory. |
| `7` | `Pin` | Requested `pin_from` core is invalid (`>= 1024`), outside process affinity (`taskset`), in `keep_off`, or unsupported under `Profile::Latency`. See [TUNING.md](TUNING.md). |
| `8` | `StorageInUse` | Exclusive directory `lock` is held by another runtime or by a thread left running after shutdown (`left_running > 0`). Stop the other owner or wait for threads to exit; never delete `lock` to bypass it. |
| `9` | `StorageNotLocal` | Directory resides on a network or user-space filesystem whose locks may not exclude another machine. Move to local storage, or pass `DirStorage::allow_not_local()` only when single-writer exclusivity is enforced externally. |
| `10` | `Cluster` | Link configuration specifies a non-zero cluster id that differs from `GroupConfig::cluster_id`. Align both ids. |

---

## Operator HTTP endpoints and `zr-ctl`

All `/admin/*` endpoints are served **only** on listeners listed in
`ServerConfig::admin_listeners` (duplicate listener indices are refused at
startup; other listeners return `404`). Every admin listener must be bound to a
loopback address (`127.0.0.0/8` or `::1`; IPv4-mapped IPv6 such as
`::ffff:127.0.0.1` is refused as non-loopback) or require a client certificate
(HTTPS with `admin_roots`) paired with an explicit identity policy
(`admin_cluster_suffix` or `admin_operators`); a server refuses to start
otherwise. Non-loopback HTTPS admin listeners enforce mandatory mutual TLS and
do not accept a bearer token alone. On loopback listeners, a server also
refuses to start unless `admin_token` or HTTPS `admin_roots` is configured. An
admin listener cannot also appear in `client_auth`.

### Security and status rules for `/admin/*`

- **Authentication**: `Authorization: Bearer <token>` (constant-time comparison,
  loopback listeners only) or an HTTPS client certificate chaining to
  `admin_roots` whose canonical DER DNS subject alternative name satisfies
  `admin_cluster_suffix` (exactly one `n<number>.<suffix>`, `0..=65,534`, no
  matching wildcard) or `admin_operators` (exactly one exact DNS name, no
  wildcard), or on loopback a single non-wildcard DNS SAN without a trailing
  dot when neither is configured. Unauthorized client certificates are refused
  during the TLS handshake before any request bytes are read. Missing/invalid
  credentials on loopback return `401` with `www-authenticate: Bearer` before
  the request body is read.
- **Browser protection**: any request carrying an `Origin` header is rejected
  with `403`. Every `POST` must carry `x-zr-admin` (e.g., `x-zr-admin: 1`),
  otherwise `403`.
- **Early data**: `POST` arriving as TLS 0-RTT early data is rejected with `425`.
- **Methods & caching**: read-only routes (`/admin/node`, `/admin/placement`,
  `/admin/members/<partition>`, `/admin/commands/<id>`) allow `GET` and `HEAD`
  only (others return `405` with `allow: GET, HEAD`); `/admin/fence`, TLS, and
  token routes allow `GET`, `HEAD`, and `POST` only (`allow: GET, HEAD, POST`);
  membership, view-rebuild, `/admin/unfence`, and `/admin/accept-loss` mutation
  routes (`/admin/members/*`, `/admin/views/rebuild`, `/admin/unfence`, and
  `/admin/accept-loss`) allow `POST` only (`allow: POST`). Every response sets
  `cache-control: no-store`.
- **No secrets over HTTP**: `/admin/reload-tls` and `/admin/rotate-token-keys`
  enforce a `0`-byte `POST` body limit (`413` on non-empty bodies). Private keys
  and token signing secrets are always read locally on the `zr-admin` thread.
- **Strict JSON**: admin `POST`s with bodies require
  `content-type: application/json` (`415` otherwise), reject any query string
  (`400`), and reject unknown fields, duplicate fields, leading zeros, escapes,
  negative numbers, floats, trailing commas, and trailing bytes (`400`).
- **Async queueing**: `POST` returns `202 Accepted` with `{"reload":N}` (TLS),
  `{"job":N}` (token routes), or `{"command":N}` (runtime membership/view
  routes, polled via `GET /admin/commands/<id>`, or `200` when answered
  synchronously). At most `16` TLS jobs (`MOST_WAITING`) and `64` total token
  jobs (`MOST_WAITING_TOKEN`) may wait; overflow returns `503`. Adjacent
  back-of-queue identical TLS reloads and `rotate-token-keys` jobs coalesce.
  Each token route retains the last `64` completed outcomes for `GET ?id=N`
  (`200` `pending`/`applied`/`refused`, `404` if `id > asked`, `410` if evicted,
  `400` if invalid).

### Admin endpoints

| Path | `POST` query / body | Max body | `GET` response |
|---|---|---|---|
| `/admin/node` | Read-only (`GET` / `HEAD` only; `POST` returns `405` with `allow: GET, HEAD`); no query | `0` B | `{"node":<u16\|null>,"cluster":<u64\|null>,"partitions":[{"partition":<u32>,"role":"..."}]}` |
| `/admin/placement` | Read-only (`GET` / `HEAD` only; `404` on single-node runtimes); no query | `0` B | `{"cluster_id":<u64>,"node_id":<u16>,"partitions":<u32>,"routing_seed":"<16 hex>","table_version":<u64>,"nodes":[...],"entries":[...]}` |
| `/admin/members/<partition>` | Read-only (`GET` / `HEAD` only; strict decimal partition id without leading zeros; `404` if not held) | `0` B | Per-partition membership snapshot (`state`, `epoch`, `durable_epoch`, `view`, `durable_log_view`, `settling`, `leader`, `leader_admin`, `record`, `pending`, `open_entry`, `learners`, `survives`) |
| `/admin/commands/<id>` | Read-only (`GET` / `HEAD` only; strict positive decimal id; `404` on single-node runtimes) | `0` B | Asynchronous membership/view command status (`pending`, `done`, or `refused` with detail) |
| `/admin/members/join` | `POST` only; `{"partition":<u32>,"record":{...},"replace":{"node":<u16>,"stint":<u64>}\|null}` | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/change` | `POST` only; `{"partition":<u32>,"kind":"add"\|"remove"\|"replace"\|"new_address",...,"hold_ns":<u64>}` (`hold_ns <= 60s`) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/drop-change` | `POST` only; `{"partition":<u32>,"expected":{...}\|null}` | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/drop-partition` | `POST` only; `{"partition":<u32>,"stint":<u64>\|null,"expected_move":{...}\|null}` | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/forget` | `POST` only; `{"partition":<u32>}` (deletes retired partition log/snapshots, leaves tombstone) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/new-group` | `POST` only; `{"partition":<u32>,"members":[...]}` (up to `32` members, `3` addresses each) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/members/transfer-leadership` | `POST` only; `{"partition":<u32>,"target":<u16>}` (`target != 65535`) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/views/rebuild` | `POST` only; `{"partition":<u32>,"view":"<name>"}` (or `"name"`, mutually exclusive, non-empty) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/fence` | `GET`/`HEAD` (no query) or `POST` `{"epoch":<u64>,"partition":<u32>\|null}` (`partition` optional; fences all partitions when omitted) | `16,384` B | `{"fenced":<bool>,"partitions":[{"partition":<u32>,"fenced":<bool>,"current_epoch":<u64>,"fenced_epoch":<u64\|null>,"blocked_client_commands":<u64>,"blocked_namespace_mutations":<u64>,"blocked_timer_commits":<u64>}]}` (poll `/admin/commands/<id>` on `POST`) |
| `/admin/unfence` | `POST` only; `{"epoch":<u64>,"partition":<u32>\|null}` (requires strictly higher `epoch > current_epoch`; stale epochs return `reason: "stale_epoch"`) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/accept-loss` | `POST` only; `{"partition":<u32>}` (arms volatile operator `accept_loss` waiver on a voting member out of normal status for `>= 4 * election_timeout` under `MemoryAcks::On`; returns `durable_head`, `commit`, `incarnation`, and optional `decided` `IncarnationChange`) | `16,384` B | — (poll `/admin/commands/<id>`) |
| `/admin/reload-tls` | Optional `?client-crls=<path>&peer-crls=<path>&admin-crls=<path>` (regular files on server host, at most 16 MiB each for CRLs); empty body | `0` B | `{"asked":N,"begun":N,"done":N,"result":"none\|reloaded\|unchanged\|refused","detail":"..."}` |
| `/admin/rotate-token-keys` | No query; empty body (invokes `ServerBuilder::token_keys_loader`) | `0` B | Optional `?id=N`; `result` is `none`, `pending`, `applied` (`edges`, `checks`, `dead`), or `refused` (`reason`, optional `refusal_code`, `leader`, `unwritten_keys`, `detail`) |
| `/admin/retire-token-keys` | No query; `{"keys":[<u32>,...]}` (1–256 ids) | `4,096` B | Same token job report schema (with optional `?id=N`) |
| `/admin/revoke-token` | No query; `{"id":"<32 hex>","until_ns":<u64>}` | `512` B | Same token job report schema (with optional `?id=N`) |
| `/admin/unrevoke-token` | No query; `{"id":"<32 hex>"}` | `256` B | Same token job report schema (with optional `?id=N`) |

Refusal `reason` values on token admin reports: `full`, `passed`, `rebound`,
`retired`, `other`, `refused`, `not_applied`, `not_everywhere`, `no_edge`,
`not_written` (with `refusal_code`, optional `leader`, and `unwritten_keys`),
`unconfigured`, `load_failed`, and `exited`.

### `zr-ctl` subcommands

Defaults: for server, reload, and token commands (`health` through
`unrevoke-token`), `--addr` defaults to `127.0.0.1:8080` and `--timeout` to
`5` seconds. Online membership and operational fleet commands (`members`
through `accept-loss`, except offline `format`) **require** `--addr` (exit `2`
if omitted) and default `--timeout` to `60` seconds. All HTTP command families
accept `http://` and `https://` URLs (with optional trailing `/`); for HTTPS,
pass `--tls --roots <CA_PEM>` (or `--ca <CA_PEM>`, an alias for `--roots`, or
an `https://` address with `--roots` / `--ca`), plus optional
`--server-name <NAME>` and `--cert <PEM> --key <PEM>` (requires default feature
`tls`; HTTP/3-only listeners are not supported by `zr-ctl`). Pass `--json` for
single-line JSON output. Local directory commands require default feature `dir`
and reject HTTP/TLS options (exit `2`).

| Subcommand | Arguments & specific flags | Purpose |
|---|---|---|
| `health` | HTTP/TLS flags | Calls `GET /healthz`. |
| `stats` | HTTP/TLS flags | Calls `GET /metrics` (on `metrics_listeners`) and formats by partition, edge, and server. |
| `node` | `--token-file` or `--cert`/`--key`, optional `--expect-node <N>` (`0..=65,534`) | Calls `GET /admin/node` (on `admin_listeners`); with `--expect-node`, exits `1` if the reported node number differs or is absent. |
| `reload-tls` | `--token-file` or `--cert`/`--key`, optional `--client-crls <PATH>`, `--peer-crls <PATH>` | Calls `POST /admin/reload-tls` and polls `GET` until done. |
| `rotate-token-keys` | `--token-file` or `--cert`/`--key` | Calls `POST /admin/rotate-token-keys` and polls `GET ?id=N`. |
| `retire-token-keys` | `<KEY_ID>...` (1–256 `u32` ids), admin credential | Calls `POST /admin/retire-token-keys` and polls `GET ?id=N`. |
| `revoke-token` | `<TOKEN_ID_HEX> --until-ns <NANOS>`, admin credential | Calls `POST /admin/revoke-token` and polls `GET ?id=N`. |
| `unrevoke-token` | `<TOKEN_ID_HEX>`, admin credential | Calls `POST /admin/unrevoke-token` and polls `GET ?id=N`. |
| `verify` | `<DIR>`, optional `--blobs <DIR>`, repeatable `--view <DIR>`, `--keyed-blobs` | Strictly read-only integrity check of a stopped data directory. |
| `backup` | `<SRC> <DST>`, optional `--blobs <DIR>`, repeatable `--view <DIR>`, `--keyed-blobs`, `--live` | Streaming backup with `ZRBK 1` self-checksummed manifest. |
| `restore` | `<BACKUP> <DST>` | Verifies manifest/SHA-256, restores fresh directory, reseals replica superblocks with `recovering = true`. |
| `drop-prepared-above-gap` | `<DIR>`, `--partition <N>` (when `<DIR>` is a node root with `partitions`) | Removes all-zero prepared WAL segments left strictly above a gap by an earlier 0.2.0 build. |
| `view` | `status \| check \| backup \| restore \| put-run \| rebuild <DIR> ...` | Offline inspection, checksum/chain-hash verification (`--clear-mark`), hard-linked backup, repair paths `(a)`/`(b)`/`(b')`/`(c)`/`(d)`, and rebuild of stopped `DiskViewStore` directories. |
| `archive` | `verify \| head \| compare \| restore [--allow-short] \| rebuild ...` | Strictly read-only inspection, `manifest.zrm` + `mpage-*.zrm` SHA-256 chain verification, head comparison, verified record-stream restore (each supporting read-only `--second-copy <PATH>` on `verify` and `restore`; `restore` fails with exit `1` if the archive does not cover the requested range unless `--allow-short` is given), and `rebuild --second-copy <PATH> --dir <PATH> --partition <N> [--hydrate] [--allow-gaps]` to reconstruct a local archive directory from a `SecondCopy` alone. |
| `members` | `--addr <admin> [<partition>]` | Calls `GET /admin/members/<partition>` (or lists all partitions from `GET /admin/node`) to show epochs, members, pending changes, and learners. |
| `add` | `<partition> <node> --at <new-admin> [--peer <addr>] [--client <addr>] [--admin-addr <addr>] [--hold <dur>] [--no-wait] [--yes]` | Joins a learner on `<node>` and commits an `add` membership change via `/admin/members/join` and `/admin/members/change`. |
| `remove` | `<partition> <node> [--stint <u64>] [--at <learner-admin>] [--hold <dur>] [--no-wait] [--yes]` | Removes a voting member (or drops a learner) from `<partition>`; requires `--yes` when fault tolerance drops. |
| `replace` | `<partition> <old-node> <new-node> --at <new-admin> [--old-stint <u64>] [--peer/--client/--admin-addr] [--hold <dur>] [--no-wait] [--yes]` | Atomically replaces `<old-node>` with caught-up learner `<new-node>` in a single epoch transition. |
| `address` | `<partition> <node> [--stint <u64>] [--peer/--client/--admin-addr] [--hold <dur>] [--no-wait] [--yes]` | Updates a member's advertised peer, client, or admin addresses in the group record. |
| `drop-change` | `<partition> [--node <u16> --stint <u64>] [--at <learner-admin>]` | Cancels an uncommitted pending membership change via `/admin/members/drop-change` (and optionally drops the learner). |
| `forget` | `(<partition> [--force] \| --all-safe)` | Verifies `durable_epoch` on peers and calls `POST /admin/members/forget` to delete retired partition data while preserving the tombstone. |
| `new-group` | `<partition> --member <node,peer[,admin[,client]]> ... [--addr <admin>] [--all-members] [--yes]` | Forms a new group on an unformed partition via `POST /admin/members/new-group`. |
| `format` | `--dir <path> --cluster-id <id> (--partition <p> \| --partitions <P> [--replicas <R>]) --node <id> --members <spec> [--routing-seed <32-hex>] [--peer-admin <addr>...] [--store <batches\|segments>] [--confirm-unreachable] [--no-peer-check]` | Formats initial format-4 superblock pair(s), `GroupArea` v1, and (with `--partitions`) `fleet.block` / `fleet.block.1` after verifying no peer already holds a formed group for that `cluster_id`. |
| `drain` | `<node> [--partitions <n>] [--timeout <dur>]` | Transfers leadership off `<node>` across every partition it currently leads using `POST /admin/members/transfer-leadership` and `preferred_leaders`. |
| `placement` | `--addr <admin> [--partition <p>] [--node <id>] [--timeout <dur>]` | Calls `GET /admin/placement` on `--addr` and prints the node's fleet table and node marks (optionally filtered by `--partition` or `--node`). |
| `move` | `<partition> <from> <to> [--at <to-admin>] [--from-admin <addr>] [--peer/--client/--admin-addr] [--from-stint <u64>] [--hold <dur>] [--max-moves <n>] [--views <v1,v2>] [--keep] [--keep-learner] [--yes] [--cancel] [--stop-after <step>]` | Runs the idempotent 7-step `MoveStep` workflow (join learner, catch up, seed views/sinks, transfer leadership if needed, register/commit `replace`, forget retired replica). When a retired source's admin address is unknown or unreachable, exits `0` and reports `forget pending` (run `zr-ctl forget --all-safe` on that node). |
| `rebalance` | `(--plan \| --apply) [--now] [--without <node>...] [--node <id=admin>...] [--max-moves <n>] [--hold <dur>] [--keep] [--yes]` | Computes (`--plan`) or executes (`--apply`) deterministic partition moves via `zr_core::placement::plan` and transfers leaders directly (optional `--now` compatibility alias). Lists any unforgotten retired sources under `forget pending` in text and JSON output. |
| `rebuild-view` | `<partition> <view> [--timeout <dur>]` | Triggers an online view rebuild on a running node via `POST /admin/views/rebuild` and polls `/admin/commands/<id>` until complete. |
| `accept-loss` | `<partition> [--peer-admin <addr>...] [--timeout <dur>]` | Waives the `MemoryAcks::On` kept-memory rule across `--addr` (and optional `--peer-admin` peers to satisfy `restart_quorum`) via `POST /admin/accept-loss` and reports `durable_head` and the span of memory-acknowledged positions that may be lost. |

**`zr-ctl` exit statuses:**

| Exit code | Meaning |
|---:|---|
| `0` | Success (`health` is `ok`; directory is clean; admin job succeeded or `unchanged`). |
| `1` | Unwell (`degraded` or `stopped`), admin job `refused`, verification damage found, or directory operation refused (`InvalidData`, `AlreadyExists`, `WouldBlock`, `InvalidInput`). |
| `2` | Invalid command line, unreadable `--roots` / `--token-file`, or unavailable compile-time feature. |
| `3` | No answer, timeout (including membership/move `--timeout` expiry after `202 Accepted`, which prints `outcome unknown` and the command ID to poll), TLS verification failure, unexpected status (including `404` on non-metrics / non-admin listener and `404`/`5xx` on membership/move endpoints), or OS I/O error. |
| `4` | Admin endpoint refused the credential (`401` or `403`). |

---

## Runbook procedures

### Partition halted after a failed write or sync

A partition never re-syncs a failed write or sync in place; it halts immediately (D41)
and returns `RefusalCode::Stopped` (`2`) for every subsequent request until
restarted. Two narrow fresh-file exceptions apply: a single-node WAL segment
roll removes a failed unwritten spare and prepares it once more before stopping
on a second failure (D202), and a replica single-batch file or park write
records `doubt.mark` and rewrites, syncs, and renames a fresh `.part` file once
after a failed directory sync (counted in `DiskStats::retried`,
`Health::dir_sync_retries`, and `zr_partition_dir_sync_retries_total`; D835),
halting on any second failure or any failed cut, removal, release, superblock,
or segment-unit write. Commands that were waiting for disk durability when the write failed
have an unknown outcome: clients must retry with the **same idempotency key**
once service resumes. In a replication group, the rest of the group continues
while a quorum remains up (D350).

By contrast, persistent or transient **read** I/O errors on replica batch files
(`.frame`), segment units (`.rseg`), or parked copies (`park/`) do **not** halt
the replica or node: they are reported as faulty at start, answered as damaged
while running, and repaired from peers automatically (`#327`, D801). If a
partition's store itself cannot be opened at group startup (for example, an
unreadable `doubt.mark` or superblock I/O error), only that partition enters
`Health::stopped` (`RefusalCode::Stopped`) while the node's healthy sibling
partitions start and serve.

**Signals:** `/healthz` HTTP `503` with `status: "stopped"`, non-empty `stopped`
listing `(partition, reason)`, `zr_partition_stopped{partition="<p>"} == 1`.

**Procedure:**

1. Record the exact health report (`zr-ctl --json health`) and inspect OS logs
   (`dmesg`, journald, SMART counters, filesystem mount state such as read-only
   remount, free space `df -h` and inodes `df -i`).
2. In a replication group, verify that at least `f + 1` other replicas are
   healthy before stopping this node.
3. Stop the process gracefully (`server.shutdown()` then `runtime.shutdown()`).
   Wait until `left_running == 0` and the process has exited.
4. Resolve the underlying storage fault (free disk space, replace failing drive,
   remount/repair filesystem as appropriate).
5. Run a read-only verification before restarting:
   ```sh
   zr-ctl verify /var/lib/zero-rs/data
   ```
   Add `--blobs <DIR>`, `--view <DIR>`, and `--keyed-blobs` if those stores live
   outside the data directory or use tenant-keyed blob naming.
6. Handle specific refusal shapes if `verify` or startup reports them
   ([FORMATS.md](FORMATS.md)):
   - **Prepared blank segment(s) above a gap** (`segment N+1 is missing below segment N+2, which is prepared and holds no record`):
     **Only** if you know with certainty that an earlier `0.2.0` build stopped
     while opening the log, remove the blank prepared segment(s) with:
     ```sh
     zr-ctl --partition <N> drop-prepared-above-gap /var/lib/zero-rs/data
     ```
     This command acquires an exclusive lock, runs read-only verification first,
     refuses without changing any file if any other finding exists or any byte
     above the gap is non-zero, and removes segments highest sequence first.
     If it is *not* known whether `N+1` held committed records, **do not** run
     it: restore from backup (single node) or rebuild from peers (group).
   - **Close record mismatch** (`the log ends at position E and was closed in order at position C`):
     segments end below `closed`. Restore segments together with the matching
     `closed` file from the same backup copy (or remove `closed` only if that
     backup copy held none).
   - **`settle` copy mismatch**: restore segments together with `settle` from
     the same copy (or remove `settle` only if that copy held none).
   - **Unrecoverable WAL corruption not covered by a snapshot**: on a single
     node, restore from the latest verified backup ([Backup and restore](#backup-and-restore));
     in a replication group, rebuild the replica from peers
     ([Lost or damaged replica](#lost-or-damaged-replica)).
7. Restart the node and confirm `zr-ctl health` exits `0` (`status: "ok"`).

### Full disk

**Signals:** partition halts with `ENOSPC` or `EDQUOT`, `followers` failing on
disk write, `sweep_error` non-null, `DiskStats::uncopied > 0` after restart,
superblock open refused while `superblock.unsynced` exists (cannot write
`superblock.new`), or `RefusalCode::Overloaded` (`1`) when a replica log hits
`max_batches` or staged blobs hit `max_staged` / `max_staged_bytes`.

**Never manually delete live WAL segments, `superblock` / `superblock.1`,
`.frame` batch files, or permanent blob files.**

**Procedure:**

1. Inspect disk usage by component (`df -h`, `df -i`, `du -sh`):
   - **Single-node WAL (`p<NNNN>/log/*.seg`, `*.pool`)**: check whether
     `snapshot_every` is `0` (disables retention), whether a `ReleaseHold` is
     stuck open during a backup, or whether a view, uncapped sink, or `blob_pins`
     follower is holding release back (`zr-ctl --json health` -> `follower_lag`;
     D48). `RuntimeConfig::log_reuse_segments` defaults to `0` (keeping no
     `.pool` spares); when set `> 0`, each partition retains up to
     `log_reuse_segments` pooled `.pool` segment files for format-5 reuse
     (#402, D902). Remember format-5 WAL batches are padded to the filesystem
     write unit (4 KiB–64 KiB; D501, D502).
   - **Replica store (`p<NNNN>/replica/batches/*.frame`, `spare.part`, `snap/received.part`)**:
     check whether a view or sink lags behind, or whether `max_batches` is sized
     for disk capacity (must be at least `2 * snapshot_every`; D487).
   - **Snapshots (`snap/snap-*.snap`)**: two newest snapshots are retained by
     default (D48); verify old `.tmp` files are not left from failed writes.
   - **Views (`view-*.base`, `view-*.journal`)**: check compaction thresholds.
   - **Blob store (`00..ff/*.blob`, `staged-*.blob`)**: permanent blobs are
     never deleted (D200), except those whose last pin an erasure released,
     which a sweep removes once the time in their `released-*.mark` has passed
     (D626). If `staged-*.blob` is large, check whether a stopped partition
     or `sweep_error` is blocking sweeps.
   - **JSON Lines exports (`<name>-*.jsonl`)**: rotate/archive old completed
     export files off the data volume once ingested downstream.
2. Immediately create headroom by freeing unrelated files (logs, old archives,
   completed backups/exports) or expanding the underlying volume/quota.
3. If an uncapped failing sink is pinning the WAL and skipping/reseeding that
   sink is acceptable, either repair the sink's destination first, or configure
   `RuntimeConfig::max_follower_lag_bytes` (`Builder::sink_cap`) so future
   outages cut the sink instead of filling the disk.
4. Once free space exists:
   - If the node was stopped (or halted with `ENOSPC`), run `zr-ctl verify <DIR>`
     before starting. On open, any `superblock.unsynced` copy completes using
     the freed space, and a replica started nearly full can release up to the
     penultimate snapshot (D488).
   - If the node kept running (for example, only a follower or sweep failed),
     confirm `followers` clears, `sweep_error` returns to `null`, and
     `zr_follower_lag_bytes` decreases as retention releases old segments.
5. Re-evaluate disk sizing, alert thresholds, `snapshot_every`, replica
   `with_reuse_segments`, and per-sink `max_follower_lag_bytes`.

### Partition archive full or refusing writes

When a replication group runs with `GroupConfig::with_archive`, each replica
archives durably committed records into `p<NNNN>/archive/seg-*.zra` and tracks
closed local segment bytes against `ArchiveConfig::archive_local_max`
([ARCHIVE.md](ARCHIVE.md)):

- At **`>= 80%`** of `archive_local_max`, `Health::followers` reports
  `(partition, "archive", "degraded: local archive at ...")` and `GET /healthz`
  turns `"degraded"`. When a `SecondCopy` is configured with
  `ArchiveFollowerConfig::auto_evict_below_degraded` (`true` by default), the
  archive worker uploads, reads back, SHA-256 verifies, and locally evicts the
  oldest closed segments until local bytes drop back below `80%`.
- At **`>= 95%`** of `archive_local_max` (or if the archive follower latches
  stopped after a disk write/sync error), `Health::followers` reports `"full: ..."`
  (or `"stopped: ..."`), gossip marks the node `archive_full: true` in
  `GET /admin/placement` so leader preference ranks it last (`D669`), and if
  this replica is the partition's **primary**, `zr_archive_overloaded` reads `1`
  and new commands are refused with `RefusalCode::Overloaded` (`HTTP 503`,
  `detail = "archive"`). Neither threshold triggers an automatic step-down on
  its own.

**Never manually delete `p<NNNN>/archive/seg-*.zra`, `manifest.zrm`, or
`mpage-*.zrm` files:** deleting a local `.zra` file that `manifest.zrm` still
marks `local = true` creates archive damage.

**Procedure:**

1. Confirm archive quota or stop state via `GET /metrics`
   (`zr_archive_local_bytes`, `zr_archive_local_max_bytes`,
   `zr_archive_overloaded`, `zr_archive_segments_evicted_total`) and
   `zr-ctl --json health` (`followers` entry for `"archive"`).
2. **If a `SecondCopy` is configured** (`GroupConfig::with_archive_second_copy`),
   check why remote upload/read-back verification or local eviction stalled
   (remote storage credentials, connectivity, quota, or permissions). Once the
   second copy accepts `put` + `get` verification again, automatic eviction
   drains local closed segments below `80%` and clears `zr_archive_overloaded`.
3. **If no `SecondCopy` is configured**, `archive_local_max` is a hard cap on
   total retained history:
   - Either configure a `SecondCopy` (`GroupConfig::with_archive_second_copy`)
     and perform a rolling restart so older segments offload and evict below
     `80%`, **or**
   - Expand underlying disk capacity, raise `ArchiveConfig::archive_local_max`,
     and perform a rolling restart.
4. **If only this replica's archive is full or stopped** while peer voting
   members still have archive headroom (`archive_full: false` in
   `GET /admin/placement`), transfer leadership to an eligible peer
   (`POST /admin/members/transfer-leadership` with the body
   `{"partition":<p>,"target":<node>}`, or `zr-ctl drain <node>` to move every
   partition the affected node leads) to restore write availability
   immediately while expanding or repairing the affected node, and
   run `zr-ctl archive verify --dir <ARCHIVE_DIR> [--second-copy <PATH>]` before
   returning a stopped node to service (or `zr-ctl archive rebuild
   --second-copy <PATH> --dir <NEW_DIR> --partition <N> [--hydrate]` to
   reconstruct a missing local archive directory from a second copy, and
   `zr-ctl archive restore --dir <ARCHIVE_DIR> [--second-copy <PATH>] --from
   <LSN> --out <FILE>` to stream evicted remote-only segments).

### Stalled storage device

The runtime runs a dedicated watchdog thread that checks every
`min(stall_after / 4, 250 ms)` (minimum 4 checks per second) whether any
single-node log write-and-sync — or any replica log write-and-sync or batch
release on the disk thread — has been waiting past `RuntimeConfig::stall_after`
(default `2 s`, minimum `10 ms`). Snapshots and reads are not watched, and a
single node's log release runs off the write path. On a single node or a
sole-member group, nothing is retried and no command waiting on that write is
acknowledged until the device answers. In a multi-replica group, a primary
whose log device stalls past `stall_after` immediately steps down to
`(view + 1, ViewChange)` (`Counters::step_downs`) without issuing another disk
write (deferring its superblock update and refusing pre-votes and writes with
`RefusalCode::NotLeader` while stalled) so the remaining healthy quorum elects a
new primary and fails over; once the stalled device answers, the deferred
superblock write flushes and the replica rejoins as a backup.

**Signals:** `/healthz` `status: "degraded"` (HTTP `200`), non-empty `stalled`
with `partition` and `waited_ms`, rising `zr_partition_stalls_total`, rising
`zr_partition_waiting` and `zr_partition_queued` (or `NotLeader` refusals and
`Counters::step_downs` on a multi-replica primary that stepped down), eventual
`zr_partition_queue_refused_total`, and on Linux possibly rising
`zr_partition_resubmits_total` and
`zr_partition_resubmit_pause_microseconds_total`.

**`io_uring` vs `std_fs` helper thread:**

- On Linux with `io_uring`, if the kernel refuses a whole submission with
  `EAGAIN` (transient memory pressure) or `EBUSY` (completion queue full),
  zero-rs collects completions, sleeps (`1 ms` doubling on `EAGAIN`, up to
  `15 ms` total; no sleep on `EBUSY`), and resubmits the **same** queued entries
  up to `4` times before spoiling the ring (refining D159). Partial submissions
  are never resubmitted. Elevated `resubmits` points to host memory or ring
  pressure rather than a dead disk.
- Without `io_uring` (non-Linux, or `--uring off` / restricted containers),
  asynchronous write-and-sync runs on a dedicated `std_fs` helper thread using
  bounded 1-slot channels. A blocked kernel syscall stalls that helper thread
  until the kernel returns.

**Procedure:**

1. Capture `zr-ctl --json health` and `zr-ctl --json stats`. Confirm whether
   `watch_error` is `null` (if non-null, the watchdog itself is not running).
2. Check host storage telemetry (`iostat -x`, `dmesg`, NVMe/SCSI reset messages,
   multipath/cloud-volume throttling, kernel `D`-state threads).
3. If in a multi-replica group, the stalled primary automatically steps down so
   clients fail over to the primary elected by the remaining healthy quorum
   (`NotLeader` / reconnect). Remove the stalled node from client load balancers
   while investigating the device.
4. If the device recovers on its own, the partition automatically leaves
   `stalled` as soon as the outstanding write finishes, flushes any deferred
   superblock write, and catches up as a backup (if the write failed, the
   partition moves to `stopped` instead).
5. If the device does not recover, shut down the server (`server.shutdown()`)
   and runtime (`runtime.shutdown()`). Both return within their
   `shutdown_grace` (default `5 s`) even when a kernel write never finishes:
   - Threads still blocked inside the kernel are **left running** and counted in
     `Health::left_running` (also `watch_error` if the watchdog stayed blocked,
     or `blob_workers` if a blob worker stayed blocked).
   - Each left thread keeps holding the directory `lock` file until its kernel
     call returns and it releases storage. Reopening in-process before
     `left_running == 0` fails with `RuntimeError::StorageInUse`.
   - Terminate/reboot the host or replace the attached device if threads remain
     wedged in uninterruptible kernel sleep (`D` state). **Never** delete `lock`
     to start a second process against the same directory.
6. After storage health is restored, run `zr-ctl verify <DIR>` and restart.

### Failing or lagging follower or sink

Followers (`snapshot`, `view`, `sink`, `blob_pins`) share a partition's follower
thread (`follower_threads`: default `0` means one thread per partition up to 4).
Error back-off is isolated **per follower**: an ordinary error retries every
`100 ms` without delaying sibling views, snapshot standbys, sinks, or blob pins
on the same partition. A panicking follower enters exponential back-off
(`100 ms` up to `60 s`) and appears in `followers` prefixed with `panicked:`.

**Signals:** `/healthz` `status: "degraded"`, entries in `followers` or
`follower_lag` with `slow: true` (after `follower_slow_after`, default `30 s`;
`0` disables) or `cut: true`; `zr_follower_lag_records`,
`zr_follower_lag_bytes`, `zr_follower_since_progress_milliseconds`,
`zr_follower_slow`, `zr_follower_cut`.

**Procedure:**

1. Inspect `zr-ctl --json health` (`followers` and `follower_lag`) to identify
   the failing/slow `partition`, `kind`, `follower`, `error`, `records`,
   `bytes`, `slow`, and `cut`.
2. **If `follower` is `"catch-up"`**:
   - A damaged/undecodable record during subscriber catch-up increments
     `zr_partition_catch_up_damaged_total`, ends the subscription with
     `RefusalCode::Damaged` (`16`), and clears from `followers` once the log
     releases past the damaged position. Follow
     [Cold-segment scrubbing and snapshot-covered damage](#cold-segment-scrubbing-and-snapshot-covered-damage).
   - A `panicked:` catch-up entry ended affected catch-ups as `Lagged`, allows
     later catch-ups to run, and stays in `followers` until process restart.
3. **If a view or snapshot standby is failing or slow**:
   - Check destination disk space, permissions, and hardware errors.
   - If the view fell behind the log (`LogError::OutOfRange` /
     `RuntimeError::Behind`), follow [Rebuilding a view](#rebuilding-a-view).
4. **If a sink is failing or lagging (not yet cut)**:
   - Fix the downstream cause (export disk full, permissions, corrupt foreign
     line in JSONL file, unreachable downstream queue/database). Once `deliver`
     succeeds, the follower leaves `followers` automatically and log release
     resumes.
   - For `JsonlSink` throughput bottlenecks: each delivery is bounded to `512`
     records or `4 MiB` and syncs once per delivery. Wrapping one `JsonlSink` in
     `Shared<JsonlSink>` serializes writes across all partitions under one
     mutex; give each partition its own `JsonlSink` instance to avoid
     cross-partition mutex contention.
   - To prevent a future failing sink from filling disk, configure a per-sink
     cap with `RuntimeConfig::max_follower_lag_bytes` (`Builder::sink_cap(name, bytes)`).
     Caps must be non-zero, name an existing sink (not a view), and run on a log
     reader that measures bytes (otherwise startup fails with
     `RuntimeError::Config`). A capped sink keeps log growth bounded to roughly
     `cap` plus one segment.
5. **If a sink is cut (`cut: true` / `zr_follower_cut == 1`)**:
   - Once `held_bytes` passes `max_follower_lag_bytes`, `SinkFollower::cut()`
     marks the sink cut (narrowing D48, D74, and D179; generalizing D380). It
     stops calling `deliver()`, reports the sink failing in `followers`, and
     excludes it from log retention so the partition stays bounded.
   - **Automatic / custom reseed**: when the log moves past the sink's position,
     the follower delivers `SinkEvent::ReseedRequired { partition, held, first, snapshot }`
     to `Sink::event`. A sink that returns `Ok(())` rebuilds its downstream
     output from a snapshot covering at least `first - 1` (e.g., `snapshot` when
     non-zero) and advances `Sink::position` to that snapshot position; the
     follower polls `Sink::position` until it reaches at least `first - 1`, then
     resumes delivering and holds log release again.
   - **Default `Sink::event` (returns `Err`)**: the sink remains failing, and
     restarting once the log has released past `held` fails with
     `RuntimeError::Behind`. Rebuild the sink state at or after `first - 1`
     offline (or drop the sink from the builder) before restarting.
6. **Replicated group `SinkMode::LeaderOnly`**:
   - Sinks default to `SinkMode::Every` (every replica exports locally). For a
     shared external sink, configure `SinkMode::LeaderOnly` (`Builder::sink_mode`);
     in a replication group this **requires** a matching `max_follower_lag_bytes`
     cap (`RuntimeError::Config` otherwise).
   - Backups pause delivery and poll `Sink::position` every `sink_poll` (default
     `1 s`; `0` is refused at start) so their logs release as the leader
     advances. On promotion to leader, the follower forgets its cached position, reads
     `Sink::position` afresh, and resumes at-least-once delivery with no gap. If
     backup `zr_follower_lag_bytes` climbs, verify the backup can read the
     shared sink's `position()` and that `sink_poll` is healthy.
7. **If `follower` is `"archive"`**:
   - `degraded:` (`>= 80%` of `archive_local_max`) or `full:` (`>= 95%`): verify
     the configured `SecondCopy` store is reachable so verified-remote segments
     evict automatically, or expand `archive_local_max` / local disk capacity.
   - `stalled:`: either `poll_from_log` hit a non-transient log reader error or
     pending gap/segment repairs remained unhealed after trying all reachable
     peers and any configured `SecondCopy`. Verify peer connectivity and
     `SecondCopy` availability, or run `zr-ctl archive verify --dir <DIR> [--second-copy <PATH>]` (which
     verifies `manifest.zrm`, all sealed `mpage-*.zrm` pages, local `.zra`
     segments, and — with `--second-copy` — evicted remote-only segments
     read-only; periodic 7-day scrubs likewise verify local segments and
     `mpage-*.zrm` pages by default unless `ArchiveFollowerConfig::with_scrub_remote(true)`
     is enabled); the entry clears automatically once polling or peer/second-copy
     repair advances.
   - `stopped:`: a local archive disk write, sync, rename, or remove failed and
     latched the partition archive fail-stop; inspect storage health and free
     space before restarting the node.

### Rebuilding a view

A view (`FileViewStore`: `view-<G>.base`, `view-<G>.journal`, and empty
`view.open` mark) holds one store per partition and tracks its own durable
checkpoint. Zero-rs does not rebuild a view automatically once it falls behind
log retention (D380).

**When needed:** `zr-ctl verify --view <DIR>` reports view corruption, a replica
installed a peer snapshot past the view's checkpoint (`LogError::OutOfRange`
while running, `RuntimeError::Behind` on restart), or projection code changed.

**Procedure:**

1. Stop the node cleanly (`server.shutdown()` then `runtime.shutdown()`).
2. Inspect the data directory and view directory read-only:
   ```sh
   zr-ctl verify --view /var/lib/zero-rs/views /var/lib/zero-rs/data
   ```
   Note each partition's log position range (`first..=last`).
3. Choose the rebuild path based on the partition's first retained log position:
   - **Case A — Full history still in log (`first == 1`):** move the damaged or
     stale view directory aside (do not delete until verified rebuilt), create
     an empty directory (or let startup create it), and restart the node. The
     view follower replays from position `1` and writes a fresh checkpoint.
   - **Case B — Early history already released (`first > 1`):** deleting the
     view alone leaves checkpoint `0 < first`, which causes startup to refuse
     with `RuntimeError::Behind`. Instead, choose one of:
     1. Copy the intact view directory from a healthy sibling replica (or a
        verified backup) whose view checkpoint is `>= first - 1` (confirm with
        `zr-ctl verify --view <COPY>`).
     2. Run an offline application seed tool that loads the partition's newest
        snapshot at position `P >= first - 1`, emits the projected entries into
        a fresh view store, and commits checkpoint `P`.
     3. Remove the view from the runtime builder if it is no longer required.
4. Verify the replacement view directory before starting:
   ```sh
   zr-ctl verify --view /var/lib/zero-rs/views /var/lib/zero-rs/data
   ```
   Confirm exit code `0`.
5. Start the node, then poll `zr-ctl --json health` until every `follower_lag`
   entry with `kind: "view"` reports `records: 0`, `slow: false`, and no entry
   remains in `followers`.

**Online rebuild (`POST /admin/views/rebuild`) and disk-backed views (`DiskViewStore`):**

- On a running replication-group node whose partition log still retains the
  starting position needed to rebuild a skipped view (D380), trigger an online
  rebuild without restarting the process:
  ```sh
  zr-ctl --addr 127.0.0.1:8080 --token-file admin.tok rebuild-view <partition> <view>
  ```
  This submits `POST /admin/views/rebuild` (`{"partition":<p>,"view":"<name>"}`)
  and polls `GET /admin/commands/<id>` until the rebuilt `RebuildableViewCell`
  catches up or returns a structured refusal. Where the log no longer starts
  at `1`, the node asks each peer in turn for a copy of the view, 2 s each,
  for up to three rounds, streaming 256 KiB pages over the bulk lane with
  backpressure and a 2 s **per-page progress** deadline (each delivered page
  resets the deadline). By default a peer transfers at most 256 MiB of keys and
  values (counting 8 bytes more for each entry; configurable via
  `GroupConfig::with_view_transfer_max_bytes`): if a view exceeds that limit,
  the peer stops scanning and answers immediately with a `too large` refusal
  naming the configured limit (and `busy` if its 64-entry request queue is
  full) rather than blaming peer health. Views above the online transfer limit
  are rebuilt from backup (`zr-ctl view restore`) instead (D628, D786).
- For stopped `DiskViewStore` directories, use `zr-ctl view status <DIR>`
  (strictly read-only), `zr-ctl view check <DIR>` (add `--clear-mark` with
  `--data <DIR>` or `--log <DIR>` only after verifying the view is clean),
  `zr-ctl view backup`, `zr-ctl view restore` (local backup `--backup <GEN>`,
  off-device copy `--from <DIR>`, or peer backup `--from <DIR> --peer`),
  `zr-ctl view put-run` (single-run repair), or `zr-ctl view rebuild` (empty for
  replay from position `1` while the log still starts at `1`).

### Lost or damaged replica

In a replication group of `2f + 1` replicas, the group tolerates up to `f`
unavailable or damaged replicas. **Never wipe, move away, or restore more than
`f` replicas at once — operate on strictly one replica at a time and wait until
it is fully caught up before touching another.**

**Automatic self-healing while running:**

- A damaged `.frame` batch file is kept as faulty (D315) and repaired from a
  peer once verified against the known chain hash (D316).
- Persistent or transient read I/O errors on replica batch files (`.frame`),
  segment units (`.rseg`), or parked copies (`park/`) are reported as faulty at
  start, answered as damaged while running, and repaired from peers
  automatically without halting the store or node (writes and syncs still halt
  the replica immediately; `#327`, D801). If a partition's store itself cannot
  be opened at group startup (for example, an unreadable `doubt.mark` or
  superblock I/O error), only that partition enters `Health::stopped`
  (`RefusalCode::Stopped`) while the node's healthy sibling partitions start and
  serve.
- A primary holding a damaged uncommitted batch that no peer holds steps down
  automatically (D322).
- A damaged batch already released by all peers is healed via peer snapshot
  installation (`received.part`, chunks of `snapshot_chunk`, default `1 MiB`;
  D367, D368, D370).
- Format-4 two-file superblocks (`p<NNNN>/replica/meta/superblock` and
  `superblock.1`) heal a single damaged copy automatically on open by rewriting
  the other copy at generation `t + 1`. An active `superblock.unsynced` mark
  causes open to recreate both files via `superblock.new` (needs free disk
  space; D515, D516).

**When operator action is required:**

- Both copies of the superblock are damaged while `superblock` exists (open
  fails without writing; D300).
- Host disk was lost or replaced.
- Earlier development-build superblock format `1`, `2`, or `3`, or legacy
  layout-1 `<first:020>.batch` files (open refuses with `Unsupported`; expected
  `.frame`).

**Procedure (one replica at a time):**

1. Confirm that the rest of the group is healthy and serving with a live quorum
   (`>= f + 1` healthy replicas).
2. Stop the affected replica cleanly and inspect its directory:
   ```sh
   zr-ctl verify /var/lib/zero-rs/data
   ```
3. Choose one recovery path:
   - **Option A — Rebuild from peers on an empty directory:**
     1. Move the damaged directory aside (`mv data data.damaged.<timestamp>`).
     2. Create a fresh empty directory.
     3. Start the replica with the **exact same** `cluster_id`, replica id,
        partition count, routing seed, peer addresses, and `PeerTls` — and
        **without** forming a new group (do not set `new_group`!). The replica
        joins in recovering mode and installs a snapshot plus log tail from its
        peers.
   - **Option B — Restore from a verified backup:**
     1. Restore into a fresh empty directory:
        ```sh
        zr-ctl restore /var/backups/zero-rs/<snapshot> /var/lib/zero-rs/data.restored
        ```
        `restore` automatically reseals every `p<NNNN>/replica/meta` format-4
        superblock to **`recovering = true`** (`view = 0`, `voted_view = 0`,
        `commit_lsn = base`, `commit_chain_hash = base_chain_hash`), preserving
        `cluster_id`, `partition`, `store`, `carried`, and opaque group `area`.
        This guarantees the restored replica cannot vote with stale state
        before catching up with the group.
     2. Verify the restored directory (`zr-ctl verify /var/lib/zero-rs/data.restored`,
        expect exit `0`).
     3. Swap paths and start the replica **without** `new_group`.
4. If the replica fails to link with peers, check:
   - `Health::peers_refused` and `LinkStats::misplaced` (partition count or
     routing seed mismatch).
   - `LinkStats::versions_refused` (peer protocol version mismatch).
   - `LinkStats::refused` / `LinkStats::failed` (peer certificate SAN, expiry,
     CRL revocation, or `cluster_id` mismatch).
5. Confirm `zr-ctl health` reports `ok`, `zr_partition_durable_lsn` catches up
   to peers, and no view or sink is refused with `RuntimeError::Behind` (if so,
   follow [Rebuilding a view](#rebuilding-a-view) or reseed/rebuild the sink).
6. Only once this replica is caught up and healthy, proceed to any other replica.

### Files and permissions

On Unix, `StdDir` creates data directories with mode `0700` and files (WAL
segments, snapshots, batch logs, state stores, lock files, and staging files)
with mode `0600` regardless of the process `umask`. Existing files or
directories created earlier are left unchanged; restrict them with
`chmod 0700` / `chmod 0600` when hardening an existing host.

`AdminToken::from_file` opens the token file without following symlinks and
refuses any regular file readable or writable by group or others
(`mode & 0o077 != 0`), requiring owner-only permissions (`0600` or `0400`).
Set `0600` or `0400` on TLS private keys, client/admin private keys, and
sealing key files as well so other local users cannot read them.

### Rotating certificates, revocation lists, token keys, tokens, and seal keys

#### 1. Public TLS certificates, SNI certificates, client roots, and admin roots

1. Monitor `zr_tls_certificate_days_left{scope="public"}`.
2. Write the replacement PEM files (`cert`, `key`, SNI pairs, `client_roots`,
   `admin_roots`) to temporary files in the same directory, `fsync` them, set
   restrictive permissions on private keys, and atomically `rename` them over
   the paths configured at startup. Never truncate/overwrite a key file in place
   while reloading.
3. Trigger reload on an `admin_listeners` endpoint (or call
   `Server::reload_tls_files` / `Server::reload_tls` in-process):
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token reload-tls
   ```
   Or over HTTPS with mutual TLS admin certificate:
   ```sh
   zr-ctl --tls --roots /etc/zero-rs/ca.pem \
     --cert /etc/zero-rs/admin.crt --key /etc/zero-rs/admin.key \
     --addr https://admin.internal:9443 reload-tls
   ```
4. Validation is all-or-nothing across public certs, SNI names, client roots,
   admin roots, and peer TLS. Exit `0` prints `reloaded` or `unchanged`. If any
   file fails to read or validate, exit is `1` (`refused`) and the server keeps
   all previously active TLS settings unchanged.
5. Handshakes begun after the reload receive the new certificates. Existing
   connections keep running unless client roots or CRLs changed and reject the
   connection's client certificate, in which case edges close those connections
   immediately and increment `zr_edge_closed_untrusted_total`.
6. When client certificates are used as credentials via
   `TokenAuth::trust_client_certs(true)` (default `false`), empty bearer
   credentials resolve to typed `VerifiedName` principals (`dns:<name>`,
   `email:<name>`, `uri:<name>`, `cn:<name>`). Common-name fallback requires
   `ServerConfig::client_common_name = true` (default `false`). A bearer token
   supplied on a request always takes precedence and never falls back to the
   client certificate.

#### 2. Peer TLS certificates and revocation lists (CRLs)

1. Monitor `zr_tls_certificate_days_left{scope="peer"}` and
   `zr_tls_crl_next_update_seconds{scope="clients"|"peer"}`.
2. **Stale CRL rule:** by default, a CRL past its `nextUpdate` fails closed —
   startup, reload, and handshakes refuse it — unless `allow_stale_crls(true)`
   is set. Once CRLs are enabled, **every** root authority in that scope must
   have a valid signed CRL issued by that root.
3. Peer certificates must carry a unique SAN naming only that replica (no
   wildcards; D393), allow both server and client auth if extended key usage is
   present, and negotiate ALPN `zr-peer`.
4. To reload existing files, run `zr-ctl reload-tls`. To attach or switch CRL
   files on the server's filesystem without restarting (even if the server
   started without CRLs), pass `--client-crls` and/or `--peer-crls` (or
   `?admin-crls=<path>` directly on `POST /admin/reload-tls` when `admin_roots`
   is configured). Each CRL file must be a regular file (opened with
   `O_NONBLOCK`, rejecting FIFOs, directories, sockets, and devices without
   blocking; symlinks to regular files are followed) and at most 16 MiB:
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token \
     --client-crls /etc/zero-rs/client.crl.pem \
     --peer-crls /etc/zero-rs/peer.crl.pem \
     reload-tls
   ```
   Ensure `ServerBuilder::peer_tls` was given the same `PeerTls` (or a clone)
   used to build `TlsLinks`; otherwise peer reload is refused.
5. Open peer links whose peer certificate is revoked or no longer chains to the
   group authority are closed immediately and counted in
   `zr_peer_links_closed_untrusted_total`. Confirm remaining replicas maintain
   quorum (D399).

#### 3. Token signing keys (rotate and permanently retire)

`zero-rs-auth` holds up to `MAX_KEYS = 16` HMAC keys (each wiped on drop).
`TokenAuth` enforces `audience`, 16-byte token `id`, `iat`, `max_lifetime`, and
`leeway` (`require_claims` defaults to `true`). No raw signing key ever crosses
HTTP or CLI arguments.

1. Add the **new** key (with a fresh numeric `u32` key id) to the local key
   source read by `ServerBuilder::token_keys_loader`, keeping the previous key
   present while existing tokens remain valid.
2. Reload on **every** node in the fleet:
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token rotate-token-keys
   ```
   (Or in-process `Server::reload_token_keys()`.) Confirm exit `0` (`applied`).
3. Switch token issuers to sign with the new key id.
4. Once all tokens signed by the old key have expired — or immediately if the
   old key was compromised — **permanently retire** the old key id(s) (1–256
   ids per request; cannot be undone):
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token \
     retire-token-keys 1 2
   ```
   (Or `Server::retire_token_keys(&[1, 2])`.) In a replication group, retirement
   writes a durable system record to **partition 0**, so target partition 0's
   primary (if aimed at a backup, the report returns `reason: "not_written"`,
   `refusal_code: "notleader"`, and `leader`). Every node replays partition 0's
   system feed to all edges and terminates active subscriptions made under the
   retired key.
5. Remove the retired key from the local key loader file afterward and run
   `rotate-token-keys` to free the ring slot.

#### 4. Revoking and unrevoking individual tokens

Revocations persist as system records in partition 0's log and are held until
`until_ns` plus `ServerConfig::clock_skew` (default `1 s`). All active
subscriptions opened under a revoked token end with a refusal across every edge.

1. Revoke a 16-byte token id (32 hex characters) until its expiry timestamp in
   nanoseconds since the Unix epoch (send to partition 0's primary in a group):
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token \
     revoke-token 0123456789abcdef0123456789abcdef --until-ns 1893456000000000000
   ```
   (Or `Server::revoke_token(id, Timestamp(until_ns))`.)
2. To lift a revocation early:
   ```sh
   zr-ctl --addr 127.0.0.1:9090 --token-file /etc/zero-rs/admin.token \
     unrevoke-token 0123456789abcdef0123456789abcdef
   ```
   (Or `Server::unrevoke_token(id)`.)
3. If a replica cannot reach partition 0's primary and its revocation feed loses
   freshness, token verification fails closed with `RefusalCode::Unavailable`
   (`17`, retry hint `1000 ms`). Restore connectivity to partition 0's primary.

#### 5. Retiring seal keys (`zero-rs-seal`)

`KeyRing` holds up to `MAX_KEYS = 64` 256-bit AEAD keys (`Aes256Gcm` or
`ChaCha20Poly1305`), wiped on drop. Production sealing draws all randomness
from the OS CSPRNG (`Sealed::new`, `Sealed::seeded_by`,
`CounterNonces::seeded_by`, and `MultiScopeKeyRing::with_entropy` are only
available under `test` / feature `testing`, D834). Removing a seal key that
still protects any retained record, snapshot, or remembered reply makes that
data unreadable, so `KeyRing::retire` requires a complete reference count.
There is no standalone `zr-ctl` offline seal-key scanner yet; scanning runs
through the embedded `References` API.

1. Add the new key to `KeyRing`, forbid legacy version-1 envelopes on it
   (`ring.forbid_key_v1(new_id)`), and set it as `current` so all newly sealed
   facts, replies, and snapshots use envelope version 3 under `new_id` (D830,
   D833).
2. If upgrading from 0.2 (where version-1 envelopes may still exist under
   `old_id`), record each partition's upgrade LSN cut-off via
   `ring.set_v1_cutoff(old_id, partition, max_v1_lsn)` so pasted version-1
   items above the cut-off (or on unlisted partitions) fail authentication.
   Fresh deployments with no version-1 data should construct `KeyRing::new_strict`
   or `Sealed::seeded_by_os_strict`.
3. Wait for new snapshots to be written and old WAL segments / remembered
   idempotency replies sealed under the old key id to roll off retention.
4. Take a reference counter bound to the ring's current generation:
   `let mut refs = ring.references();`. Do not add keys or switch `current`
   until retirement finishes (or `retire` returns `RetireError::Stale`).
5. Walk **every** retained stored item across all partitions:
   - For each parsed log record (`RecordView`), call
     `References::count_record_any(&record)` (or `count_record` for v1-only
     legacy stores). Group and system records are skipped; every fact and every
     idempotent or non-empty reply is counted (a corrupt or empty idempotent
     reply counts toward `other`).
   - For each retained snapshot and remembered reply outside log records, call
     `References::count_any(bytes)`.
   - For any item that could not be read, call `References::count_unreadable()`.
6. Inspect `refs.referenced_ids()` (along with `refs.of(old_id)`,
   `refs.counts()`, and `refs.other()`). If `old_id` still appears, keep the key
   and wait until remaining items are re-sealed or released.
7. Mark the scan whole with `refs.complete()` and call `ring.retire(old_id, &refs)`.
8. Handle `RetireError` outcomes:
   - `Unknown(id)` / `Current(id)`: wrong id or still active sealing key.
   - `Stale(id)`: ring changed after `references()`; re-scan from step 3.
   - `Incomplete(id)`: `complete()` was not called.
   - `Unread { id, count }`: `count` items were unreadable or named an unknown
     key; inspect/repair before retiring any key.
   - `Referenced { id, count }`: `count` items are still sealed with `id`; keep
     the key until `count == 0`.

### Graceful shutdown and draining connections

Always stop the network server **before** stopping the runtime:
`server.shutdown()`, then `runtime.shutdown()`.

At server start, `ServerConfig::shutdown_grace` must be greater than or equal to
`ServerConfig::linger` (both default to `5 s`; enforced with
`ServerError::Config`, revising D106).

**What happens during `server.shutdown()`:**

1. Edge threads stop accepting new TCP connections, refuse new QUIC handshakes
   (`room = 0`), and skip STARTTLS upgrades.
2. Every open connection is notified **immediately**, even while requests are in
   flight (revising D106 and D109):
   - **HTTP/1.1:** marks active exchange with `connection: close`, ignores
     pipelined requests behind it, refuses unread buffered requests with `503`
     (`retry-after: 1`, `zr-retry-after-ms: 1000`, `connection: close`), and
     closes idle keep-alive connections cleanly.
   - **HTTP/2:** two-step RFC 9113 `GOAWAY` (`0x7fff_ffff` + `PING`, then
     `last_handled`), completes open streams, and ignores later streams.
   - **HTTP/3:** sends `GOAWAY(next_request)`, resets later streams with
     `H3_REQUEST_REJECTED`, finishes open exchanges, and closes with
     `H3_NO_ERROR`.
   - **Native (`zr1`):** enters draining phase while `in_flight > 0`, refuses
     new commands/blobs with `RefusalCode::ShuttingDown` (`11`), keeps answering
     `PING`, delivers all in-flight replies, and sends `GOAWAY(ShuttingDown)` as
     the final frame.
   - **MQTT:** stops reading new packets, finishes `PUBACK` for in-flight QoS 1
     publishes, leaves unread publishes unacknowledged for client replay, and
     preserves kept sessions.
   - **SMTP:** drains in-flight `Storing` / `Deciding` work and replies `421`.
3. Once a carrier finishes (`is_done()`), its `linger` flush deadline starts,
   clamped to `min(now + linger, draining_deadline)` so no flush outlasts
   `shutdown_grace`. Long-lived SSE and WebSocket streams terminate at
   `shutdown_grace`.

**What happens during `runtime.shutdown()`:**

1. Clears ordinary follower retry back-off once (skipping cut sinks and leaving
   panic back-off intact) for a final flush attempt.
2. Takes a final snapshot of each partition when `snapshot_on_shutdown` is
   `true` (the default) to shorten the next restart's replay.
3. Waits up to `RuntimeConfig::shutdown_grace` (default `5 s`) for in-flight
   writes, the `zr-admin` thread, followers, and blob workers to exit.

**Operator steps:**

1. Remove the node from load balancers / service discovery first (so new
   connections stop arriving ahead of signal delivery).
2. Signal the process to run `server.shutdown()` followed by
   `runtime.shutdown()`. Set `shutdown_grace` above your expected tail request
   duration (and `>= linger`).
3. Confirm clean exit and that `left_running == 0` before starting the new
   process on the same directory. If the process left stalled threads running,
   see [Stalled storage device](#stalled-storage-device).

### Cold-segment scrubbing and snapshot-covered damage

The runtime paces background read-only scrubbing of **single-node sealed WAL
segments** and **permanent blobs** through separate file handles with zero lock
contention against writers:

- `RuntimeConfig::scrub_interval`: target time between starts of consecutive
  passes (default `1 h`, minimum `1 ms`).
- `RuntimeConfig::scrub_rate`: aggregate read ceiling in bytes/second divided
  evenly across all partitions and the blob store (default `16 MiB/s`; `0`
  disables scrubbing).
- `RuntimeConfig::scrub_step`: bytes checked per step before yielding the
  follower thread (default `1 MiB` plus at most one log batch or one 64 KiB blob
  chunk).

Replicated group partitions scrub using `ReplicaConfig::scrub_interval` (default
`10,000,000 ns` / `10 ms` tick cadence) and repair faulty `.frame` batches from
peers automatically (D319).

Each damaged unit is reported once and skipped on later passes while the process
runs. Unreleased sealed WAL segment files missing on disk are reported once as
damage (`"segment missing"` at offset `0`). Segments released by retention or
blobs removed mid-pass are counted as skipped, not damaged.

**Snapshot-covered damage at startup (revising D296 and D481):**
When opening a single-node log, if the second-to-last segment contains damage
(`Log::damage_at_open`), **and** the newest usable snapshot covers that segment,
startup **succeeds**, records the damage in `Health::log_damage` (`/healthz`
`scrub.log`), and increments `zr_partition_scrub_damage_total`. The periodic
scrub does not double-report it during that run, but every subsequent restart
reports it again until retention releases the damaged segment. Any reader that
still reaches into that segment (a lagging view or sink, or a subscription
resuming from before the snapshot) encounters the error (`RefusalCode::Damaged`
[`16`] for subscriptions).

**Procedure when scrub reports damage:**

1. Capture `zr-ctl --json health` (`scrub.log`, `scrub.blobs`) and
   `zr-ctl --json stats` (`zr_partition_scrub_damage_total`).
2. **Immediately take a verified backup** while the live state and newest
   snapshot are intact ([Backup and restore](#backup-and-restore)).
3. Check hardware and kernel health (`dmesg`, SMART, filesystem scrub/ECC memory
   counters). Treat silent corruption as a sign of failing hardware until proven
   otherwise.
4. **For damaged sealed WAL segments covered by a newer snapshot:**
   - Ensure all views, sinks, and `blob_pins` followers advance past the damaged
     segment (rebuild any follower stuck behind it).
   - Once the penultimate snapshot advances past the damaged segment, normal
     retention releases the file and the warning disappears after the next
     restart.
5. **For damaged WAL segments NOT covered by a snapshot** (or if a partition
   later fails to open):
   - Single node: restore from a clean backup.
   - Replication group: rebuild the replica from peers
     ([Lost or damaged replica](#lost-or-damaged-replica)).
6. **For damaged permanent blobs (`scrub.blobs > 0`):**
   - Identify the damaged file names via in-process `Health::last_blob_damage`
     (keep confidential under shared naming) or offline
     `zr-ctl verify --blobs <DIR>`.
   - In a replication group with peer blob replication, corrupt blobs read by
     peer serving, copier stats, or client loads are automatically quarantined
     in place (`<name>-<length>.corrupt` / `corrupt-staged-<expires>-<name>-<length>.corrupt`),
     counted in `Health::blob_damage`, and repaired in the background from
     healthy peers (`D654`), cleaning up the `.corrupt` file once the
     replacement syncs. On a single node (or if every group holder is damaged),
     restore the affected `<name>-<length>.blob` file(s) from a known-good
     backup and verify SHA-256 / `zr-ctl verify` exits `0`.

### Backup and restore

All directory tools stream files in bounded 64 KiB buffers, reject symlinks and
path traversal (`..`, absolute paths, backslashes, NUL bytes), and require the
optional `dir` feature on `zr-ctl`. The WORM archive subcommands require the
optional `archive` feature on `zr-ctl`. Build `zr-ctl` from `zero-rs-client`
with `--features dir,archive` when local directory or archive subcommands are
needed (default features enable `tls` only so library consumers do not pull in
the embedded engine or archive crates).

**Limit for replication groups.** A directory backup of a replica restores that
replica's files, not the group's agreement. A restored replica comes back
unanchored and recovers from the others (D311): it needs `f + 1` live replicas
that answer, one of them the primary. So directory backups can bring back up to
`f` lost replicas of a group, but **not a group that lost more than `f`
replicas**, and not the only member of a one-member group whose superblock is
untrusted: no supported command yet anchors a restored replica as the source
of truth or forms a new group seeded from it (issue #260). To survive the loss
of a majority, keep the partition's history outside the group as well: the
segment archive and its second copy (`GroupConfig::with_archive`,
`with_archive_second_copy`), or an application-level export, from which a
new group is formed and its state reloaded.

#### 1. Verify a stopped directory (strictly read-only)

```sh
zr-ctl verify /var/lib/zero-rs/data
# With external stores or tenant-keyed blobs:
zr-ctl verify --blobs /var/lib/zero-rs/blobs \
  --view /var/lib/zero-rs/views \
  --keyed-blobs \
  --json /var/lib/zero-rs/data
```

`verify` opens every file strictly read-only (`ReadOnlyDir`) — works on
`chmod 0555/0444` directories, never writes, creates, locks, truncates, or
repairs any file. Checks `partitions` metadata (printing routing fingerprint,
never the raw seed), single-node WAL segments (formats `1`, `2`, `3`, and `5`
kind `0`/`1`, pooled `.pool` spares when `RuntimeConfig::log_reuse_segments > 0`
(or `WalConfig::reuse_segments > 0`), headers, batch padding, trailing zeros,
chain links, `closed`, `settle`, blank prepared above gap), snapshots (`.snap`,
`.tmp`, `.unsynced`), disk-backed table stores (`p<NNNN>/state` checkpoint
`.seal`/`.intent` companion pairs, sealed and unsealed `.run` files, `.tmp`, and
standing `.damage` marks, accepting an intact disk-state seal as covering a
released WAL prefix), replicated format-4 superblocks (single- vs both-copy,
`superblock.unsynced`, `superblock.new`, legacy `1`–`3` and unsupported `> 4`),
replica logs (`.frame`, refusing legacy `.batch`, flagging `.part`, validating
two-copy `doubt.mark`, and inspecting `.rseg` + `park/`), views (base v1/v2,
journal v1/v2, `view.open`, and for single-node partitions checking that each
mapped view's checkpoint lies within the partition's retained WAL range), and
blobs (SHA-256 filename match unless
`--keyed-blobs`). Exits `0` when clean, `1` if any finding exists.

#### 2. Take an offline backup

```sh
zr-ctl backup /var/lib/zero-rs/data /var/backups/zero-rs/2026-12-07
```

- Holds a shared `flock` on `<SRC>/lock` if present and refuses if a live node
  holds an exclusive lock (exit `1`).
- Refuses a non-empty `<DST>` or any `<DST>` overlapping `<SRC>`, `--blobs`, or
  `--view`.
- Copies embedded or explicitly passed `--view` directories (single newest
  generation per view) **before** partition logs, then copies each partition's
  **newest intact snapshot** (skipping `.unsynced` or damaged snapshots), up to
  two intact `p<NNNN>/state` sealed checkpoints (`.intent`, `.seal`, and their
  referenced `.run` files, omitting node-local `state-device` and transient
  `exports/`, `incoming/`, `*.tmp`, and `*.damage` entries), and all WAL
  segments currently retained on the node (preserving segments below the newest
  snapshot or disk-state seal still needed by lagging views, sinks, or older
  checkpoints) or replica `.frame` batches covering that snapshot onward, and
  finally copies embedded or `--blobs` directories. Refuses if any mapped view's
  checkpoint is ahead of its partition's copied log end or behind its copied log
  start.
- Syncs every copied file and subdirectory, writes streamed SHA-256 digests into
  `manifest.tmp` (`ZRBK 1` plain-text format ending with a self-checksum line),
  atomically renames to `manifest`, and syncs `<DST>` and newly created parent
  directories. Rolls back partial output on error.

#### 3. Take a live backup

- **Preferred (in-process):** call `Runtime::backup(src, dst, &opts)` or
  `Handle::backup(src, dst, &opts)`. Both automatically acquire a `ReleaseHold`
  (`Runtime::hold_release()` / `Handle::hold_release()`), pausing single-node
  follower retention (`PartFollowers::release`), deferring `DiskStore`
  checkpoint seal/intent/run file unlinking (`p<NNNN>/state`) without stalling
  flushes or merges, and pausing replicated group disk-thread releases
  (`DiskOp::Release`) while draining any release already in flight.
- **External CLI:**
  ```sh
  zr-ctl backup --live /var/lib/zero-rs/data /var/backups/zero-rs/live-copy
  ```
  `--live` bypasses the source `lock` check; **your application must hold a
  `ReleaseHold` for the entire duration of the external copy** so log retention
  does not delete segments mid-copy.
- Source files are never modified. Views are copied (retrying cleanly across
  concurrent view compactions) **before** partition logs so live writes cannot
  advance a copied view past a copied log. In the **destination** copy only,
  incomplete torn tails of active WAL segments and active view `.journal` files
  are zero-padded or truncated to the last valid unit-aligned record. For
  replicated `BatchFiles`
  partitions, `.frame` files strictly at or below `snap_lsn` are omitted (the
  manifest records the effective base and chain hash), `doubt.mark` is copied
  when present, copied `.frame` files are re-verified in `<DST>`, and legacy
  `.batch` files are refused.

#### 4. Restore from backup

```sh
zr-ctl restore /var/backups/zero-rs/2026-12-07 /var/lib/zero-rs/data.new
zr-ctl verify /var/lib/zero-rs/data.new
```

- Refuses a non-empty `<DST>` or overlapping `<BACKUP>` / `<DST>`.
- Validates `manifest` size (`<= 64 MiB`), strict line grammar, and
  self-checksum; rejects symlinks and unsafe paths before writing to `<DST>`.
- Verifies exact byte length and SHA-256 for every file while streaming
  (including `p<NNNN>/state` `.intent`, `.seal`, and `.run` files recorded in
  `ZRBK 1`), syncs every file, verifies `partitions` metadata matches the
  manifest. Node-local `state-device` is recreated automatically when a
  `disk_state` runtime starts on `<DST>`.
- **Superblock resealing:** for every restored `p<NNNN>/replica/meta`, `restore`
  writes both `superblock` and `superblock.1` with `recovering = true`,
  `view = 0`, `voted_view = 0`, `commit_lsn = base`, and
  `commit_chain_hash = base_chain_hash` (preserving `cluster_id`, `partition`,
  `store`, `carried`, and group `area`).
- Syncs subdirectories bottom-up, `<DST>`, and the parent directory of a newly
  created `<DST>`; rolls back on error.
- For replicated groups, restore **one replica at a time** and start without
  `new_group`.
- Under `Durability::Relaxed`, restoring over an earlier restore limits
  run-book validation for runs prior to the earlier restore (resumes may answer
  `Lagged`; see [GUARANTEES.md](GUARANTEES.md)).

### Upgrading from 0.2.0 to 0.3.1 and rolling back

(`0.3.1` superseded `0.3.0` as the release following `0.2.0` and includes all
`0.3.0` and `0.3.1` changes; `0.4.x` reads all `0.2.0` and `0.3.1` formats as
described in [FORMATS.md](FORMATS.md).)

Cross-reference [FORMATS.md](FORMATS.md) (exact format matrix) and
[RELEASING.md](RELEASING.md) (peer protocol version rules).

#### Before upgrading

1. **Take a verified backup of the 0.2.0 directory** (plus views, blobs, and
   JSON Lines export directories) while stopped. Once 0.3.1 writes new data,
   this backup is your rollback source.
2. **Check disk capacity for batch padding.** 0.3.1 pads every WAL batch with
   zeros to the directory's write unit (`4 KiB`–`64 KiB`; D501, D502). Small
   unbatched single-command appends occupy far more space than in 0.2.0 (roughly
   48× on a 4 KiB unit and 190× on a 16 KiB unit for tiny single-record
   batches). Directories whose write unit exceeds `64 KiB` are refused at open.
3. **Check Server-Sent Events (SSE) compatibility.** In a mixed 0.2.0 / 0.3.1
   fleet (or if you may roll back with active browser subscribers), configure
   `EventIds::Compatible` before upgrading. The 0.3.1 default (`EventIds::Marks`)
   emits three-part `@run` event ids that 0.2.0 rejects with HTTP `400`. Switch
   to `EventIds::Marks` only after every node runs 0.3.1.
4. **Check token claim settings.** `TokenAuth::require_claims` defaults to
   `true` in 0.3.1 (requiring audience, token id, and `iat`). Verify issuers
   supply those claims (or configure `require_claims(false)` explicitly) before
   cutting over.
5. **Check for 0.2.0 crash leftovers.** Run `zr-ctl verify <DIR>` against the
   stopped 0.2.0 directory. If it flags blank prepared segment(s) above a gap
   from a stopped 0.2.0 open, resolve with `drop-prepared-above-gap` only when
   confirmed safe ([Partition halted after a failed write or sync](#partition-halted-after-a-failed-write-or-sync)).

#### How 0.3.1 opens a 0.2.0 directory

| Store | What 0.3.1 reads | When 0.3.1 writes a new format |
|---|---|---|
| `partitions` | Reads 0.2.0 decimal count; leaves file untouched (adds empty `lock`, ignored by 0.2.0). | Only fresh directories configured with a routing seed write a `seed siphash-1-3` line. |
| WAL (`p<NNNN>/log/*.seg`) | Reads formats `1` (0.2.0), `2`, `3`, and `5`. Never rewrites or pools existing format-1 segments. | **First append** opens a new format-5 (`ZRWAL\0\0\x05`) segment with unit-aligned zero-padded batches (D293, D294). An open with no append and no crash recovery leaves format-1 segments and `closed` untouched. Crash recovery uses temporary `settle` (`settle.new` -> `settle`; D511). |
| Records | Reads versions `1` and `2`. | Version `2` for commands with scoped idempotency keys (`EngineConfig::idem_scope`, on by default), written only inside format-5 segments. |
| Snapshots (`snap-*.snap`) | Reads payload versions `2` and `3`. | Writes version `3` while remembering scoped idempotency keys, version `2` otherwise. Adds temporary `snap-<P>.unsynced` mark during creation. |
| Views (`view-*`) | Reads journal v1/v2 and base v1/v2. Does not append to journal v1. | **First commit** moves the view to the next generation with a unit-aligned journal v2 (D503) and empty `view.open` mark. Incremental compaction writes base v2. |
| Blobs (`00..ff/*.blob`) | Reads all 0.2.0 shared-naming blobs unchanged. **Do not switch an existing shared store to `BlobScope::TenantKeyed` in place** (no migration; old names return `NotFound`). | Writes `staged-*.blob`, `pinned-*.lsn`, and `swept.time` only when `App::TRACKS_BLOBS` enables staging. |
| JSON Lines exports | Reads unchecksummed 0.2.0 files. | **At open**, immediately begins a new numbered `.jsonl` file with per-line `crc32c` checksums and unit-aligned space padding (D504), plus `<name>.lock`. |
| Replicated groups (`replica/`) | New in 0.3.1 (not present in 0.2.0; D317). Peer protocol `Versions::RELEASED` is `2..=2` ([RELEASING.md](RELEASING.md), [WIRE.md](WIRE.md) section 11). | Refuses development-build superblock versions `1`–`3` and legacy layout-1 `<first:020>.batch` files (`Unsupported`; expected `.frame`). Replace one replica at a time on an empty directory without `new_group`. |

Future releases that bump the peer protocol keep the preceding version in
`Versions::RELEASED` for rolling upgrades; during such upgrades monitor
`Health::unknown_messages`, `Health::unreadable_messages`, `LinkStats::stale`,
`LinkStats::versions_refused`, and `LinkStats::skipped`.

Native wire clients negotiate `CAP_MARKS` (capability bit `4`) and WebSocket
subprotocol `zr.v3` automatically; 0.2.0 clients continue to interoperate.

#### Upgrade steps

1. Stop 0.2.0 cleanly and complete the backup and verification steps above.
2. Verify `ServerConfig::shutdown_grace >= ServerConfig::linger` (both default
   to `5 s`) and configure any new 0.3.1 settings (`stall_after`,
   `scrub_interval`, `follower_slow_after`, `max_follower_lag_bytes`,
   `admin_listeners`, `token_keys_loader`).
3. Start the 0.3.1 binary against the data directory.
4. Check `zr-ctl health` (exit `0`), `zr-ctl stats`, and run read/query smoke
   checks matching pre-upgrade balances/state.
5. Once traffic is healthy across every node, switch SSE `EventIds::Compatible`
   to `EventIds::Marks` if applicable.
6. For `zero-rs-seal` deployments upgraded from 0.2.0, rotate to a fresh seal
   key marked `forbid_key_v1`, record each partition's upgrade LSN cut-off via
   `set_v1_cutoff` on the pre-upgrade key, and retire the pre-upgrade key once
   `References::count_record_any` / `count_any` reports zero references (see
   [Retiring seal keys (`zero-rs-seal`)](#5-retiring-seal-keys-zero-rs-seal)).

#### Rolling back to 0.2.0

- **After any 0.3.1 write (format-5 segment, snapshot payload v3, or view
  journal/base v2):** 0.2.0 **cannot** open the directory (it refuses format-5
  segments with `"segment N has a damaged header"`, snapshot payload `3` with
  `"not a snapshot of this version"`, and view journal/base v2 by version).
  Stop 0.3.1 and **restore the pre-upgrade 0.2.0 backup** taken before the
  upgrade.
- **If 0.3.1 opened and stopped cleanly with zero appends and no shutdown
  snapshot (`snapshot_on_shutdown = false`):**
  1. If 0.3.1 crashed mid-open and left a `settle` file in any `p<NNNN>/log`,
     open and close cleanly **once with 0.3.1 first** so `settle` is applied and
     removed — 0.2.0 ignores `settle` and could cut and overwrite the tail it
     guards.
  2. `partitions`, format-1 `.seg` files, payload-v2 snapshots, v1 views, and
     shared `.blob` files remain readable by 0.2.0 (`lock` is ignored).
  3. For JSON Lines exports, 0.3.1 creates a new empty header-only `.jsonl` file
     at open, which 0.2.0 refuses (`"does not begin with a header this sink wrote"`).
     Confirm that newest file contains only the header (no committed record
     lines) and remove it (or restore the export directory from the pre-upgrade
     backup) before starting 0.2.0.
- **Caveats after rollback:**
  - Under `Durability::Relaxed`, 0.2.0 keeps no record of runs (`Storage::runs`),
    so a crash losing a record followed by a rewrite at the same position while
    running 0.2.0 is not caught by run checks later.
  - If staged blobs exist and 0.2.0 releases WAL segments past unpinned facts,
    the next 0.3.1 start permanently keeps every remaining staged blob so none
    is lost.

### Blob storage and shared-store operations

#### Permanent retention rule (`D200`)

`BlobStore` has **no removal operation for permanent blobs** (D200). Any blob
committed under a shared or tenant-keyed name when staging is disabled (or when
an application does not set `App::TRACKS_BLOBS`), and any staged blob once
pinned by a committed fact, **remains on disk permanently**. In particular, when
staging is off, a blob uploaded by SMTP whose `smtp.message` command is later
refused stays on disk; upload volume is bounded by `zr.blob.store` checks, rate
limits, `max_blob` (default `64 MiB`, hard format ceiling `1 TiB`), credentials,
and per-tenant quotas below. Plan long-term disk capacity accordingly.

#### Staging, pinning, and sweeps

Staging is active only when the application sets `App::TRACKS_BLOBS` (with
deterministic `App::blob_refs`) and the store supports staging (`FileBlobStore`
and `MemBlobStore` do):

- Uploads land as `staged-<expires>-<name>-<length>.blob` expiring after
  `RuntimeConfig::blob_ttl` (default `300 s`) measured from the later of wall
  clock and the newest partition record timestamp. Commands naming a staged blob
  must be decided before expiry; watch NTP/clock discipline because a forward
  clock jump shortens the window.
- Each partition runs a `blob_pins` follower (`FollowerKind::BlobPins`) that
  durably pins referenced blobs and writes `pinned-<partition>.lsn` (`ZRPN`).
  The log never releases past unpinned facts.
- A blob worker sweeps expired unpinned blobs every `RuntimeConfig::sweep_every`
  (default `60 s`) up to the lowest pinning horizon across **all** partitions,
  recording `swept.time` (`ZRSW`). **One stopped partition pauses sweeps across
  the entire blob store** until restarted, causing `staged-*.blob` files to
  accumulate.
- If WAL records are released while pinning is inactive (for example,
  `TRACKS_BLOBS` disabled, running without a blob store, or running `0.2.0`),
  the next staged start pins all existing staged blobs permanently so no
  referenced blob can be swept.
- Rising `missing_blobs` (`Health::last_missing`, up to 16 entries) means a
  committed fact named a blob never uploaded or already swept past `blob_ttl`.

#### Shared vs tenant-keyed naming

- **`BlobScope::Shared` (default):** files are named by content SHA-256 across
  all callers. Anyone knowing a blob's name can read it, so never expose
  in-process `Health::last_blob_damage` or `Health::blob_workers` panic text to
  untrusted clients (`/healthz` already redacts them).
- **`BlobScope::TenantKeyed`:** names are keyed per tenant with HMAC using a
  secret of at least 16 bytes (32 random bytes recommended). **There is no secret
  rotation:** changing the secret leaves all existing blobs unreachable
  (`NotFound`). Keying isolates *names*, not *content* (files remain plaintext
  on disk with content SHA-256 in the header; encrypt with `zero-rs-seal` if
  confidentiality at rest is required). Always pass `--keyed-blobs` to
  `zr-ctl verify` and `zr-ctl backup` on a tenant-keyed store.

#### Staging bounds and per-tenant quotas (`BlobConfig`)

| Setting | Default | Scope | On breach | Notes |
|---|---|---|---|---|
| `max_blob` | `64 MiB` | Global (max `1 TiB`) | `TooLarge` (`413`) | Checked before staging or queue bounds. |
| `max_staged` | `65,536` blobs | Global | `StoreError::Full` / `Overloaded` (`503`, SMTP `452`) | Duplicate already-held content takes no room. |
| `max_staged_bytes` | `16 GiB` | Global | `StoreError::Full` / `Overloaded` (`503`, SMTP `452`) | Should be at least `max_blob`. |
| `max_staged_per_tenant` | `None` | `TenantKeyed` only | `StoreError::Full` / `Overloaded` | Prevents one tenant from exhausting global staging slots; blobs found staged at open count toward global only. |
| `max_staged_bytes_per_tenant` | `None` | `TenantKeyed` only | `StoreError::Full` / `Overloaded` | Prevents one tenant from exhausting global staging bytes. |
| `max_added_bytes_per_tenant` | `None` | `TenantKeyed` only (staging off) | **`StoreError::Invalid`** (not `Full`) | In-memory byte counter per tenant since store open (resets to `0` on reopen); blobs pinned from staging do not count. Retrying fails until reopen. |
| `max_counted_tenants` | `65,536` | With `max_added_bytes_per_tenant` | **`StoreError::Invalid`** | Max `16,777,216` (`2^24`). Memory cost is ~100 bytes per counted tenant (~6.1 MiB at default, ~1.5 GiB at max). |

Query per-tenant usage in-process via `BlobStore::tenant_use(tenant)`
(`TenantUse { staged, staged_bytes, added_bytes }`). Per-tenant usage is not
emitted on `/metrics` because tenants are keyed by 32-byte HMAC and cannot be
enumerated safely.

#### Integrity checks and worker failures

- `BlobConfig::read_back` (default `true`) reads written bytes back before
  finalizing a blob name; `BlobConfig::verify_on_read` (default `false`) runs
  full SHA-256 on file open in addition to per-64 KiB-chunk CRC-32C checks.
- `RuntimeConfig::blob_workers` defaults to `4` threads (`blob_queue` default
  `1,024`). Single-blob content corruption in a replication group quarantines
  only the affected blob (`BlobStore::quarantine`), increments
  `Health::blob_damage`, and repairs it from healthy peers without stopping blob
  workers (`D654`). Out-of-space (`ENOSPC`/`EDQUOT`) while creating or writing
  an unnamed temporary upload file (`write-*.tmp`) before its sync aborts only
  that upload with `StoreError::Full` without stopping the store, so sweeping
  expired staged blobs or freeing space lets subsequent uploads, pins, and
  sweeps proceed without reopening. By contrast, a failed sync, post-naming or
  mark-file failure, other directory I/O failure (`StoreError::Io`), or store
  panic stops the affected store/worker and appears in `/healthz` `blob_workers`
  (detail in `Health::blob_workers`). Restart the node after diagnosing; if
  every worker stops, all blob requests fail.

### Fleet placement, membership, and move operations

Multi-partition fleets place `P` partitions across `n` numbered nodes
(`0..=65,534`) under one `cluster_id` and fixed routing seed ([PLACEMENT.md](PLACEMENT.md)).
Each partition's authoritative membership lives inside its own replicated log
and format-4 superblock pair; node placement tables (`GET /admin/placement`)
and `fleet.hints` are hints only, and no move starts automatically.

#### 1. Formatting a fleet with an initial placement

Never let a server auto-format a production cluster. Format each initial
partition replica offline with `zr-ctl format` before starting nodes:

```sh
zr-ctl format \
  --dir /var/lib/zero-rs/data \
  --cluster-id <ID> \
  --partition <P> \
  --node <NODE_ID> \
  --members 0,10.0.0.10:7000,10.0.0.10:8080,10.0.0.10:7070 \
  --members 1,10.0.0.11:7000,10.0.0.11:8080,10.0.0.11:7070 \
  --members 2,10.0.0.12:7000,10.0.0.12:8080,10.0.0.12:7070 \
  --peer-admin 10.0.0.11:8080,10.0.0.12:8080 \
  --store segments
```

- `zr-ctl format` queries every `--peer-admin` and refuses to write if any peer
  already belongs to a formed group with the same `cluster_id`. Pass
  `--confirm-unreachable` only during a brand-new cold cluster bootstrap when
  peers are not yet listening.
- Keep `P` and the 16-byte routing seed identical across every node in the
  fleet; neither can change after format. Use `--store batches` (default) or
  `--store segments` (`SegmentStore`, format-4 `.rseg` files) consistently.
- Spread initial partition members across nodes using ring placement (each node
  holds within one replica and leads within one primary of even, keeping the
  peer sharing graph connected).

#### 2. Enrolling a new node into an existing fleet

1. Provision a fresh node with an unused `NodeId` (`0..=65,534`) and a TLS
   certificate chaining to the fleet CA whose DNS SAN is
   `n<node_id>.<fleet_suffix>`.
2. Start the node with the fleet's exact `cluster_id`, `P`, routing seed, and
   `GroupConfig::node(...)` (empty partition set; no local partition superblocks
   yet), using the same `Builder` configuration (including `.view(...)`,
   `.sink(...)`, and application tables) as the rest of the fleet. Unheld slots
   do not invoke view or sink makers until a partition opens on `join` or
   `new_group` (which validate configuration and makers before writing
   `superblock` or `learner.move`), and in-process `View` calls on unheld or
   retired partitions return `StoreError::NotHeld(partition)` (`View::held`
   reports `false`).
3. Point the new node at at least one existing fleet member (feeder link) and
   verify `zr-ctl --addr <NEW_ADMIN> node --expect-node <NODE_ID>` and
   `zr-ctl --addr <NEW_ADMIN> placement` report the fleet's `cluster_id`,
   `routing_seed`, and current placement entries.
4. Once enrolled, move or rebalance partitions onto the new node using
   `zr-ctl move` or `zr-ctl rebalance`.

#### 3. Moving a partition (`zr-ctl move`), cancelling (`--cancel`), and `--keep-learner`

`zr-ctl move` moves one replica of `<partition>` from `<from>` to `<to>` via a
single `replace` reconfiguration (never widening a 3-node group to 4 voters):

```sh
zr-ctl --addr <ADMIN> --token-file admin.tok \
  move <partition> <from> <to> \
  --at <to-admin> \
  --peer <to-peer-addr> --client <to-client-addr> --admin-addr <to-admin-addr> \
  --views <v1,v2>
```

- **Idempotent 7-step sequence (`MoveStep`):** join `<to>` as a learner
  (`POST /admin/members/join` with `learner.move` metadata), wait for log and
  snapshot catch-up, wait for requested `--views` and sinks to catch up,
  transfer leadership away from `<from>` if it currently leads
  (`POST /admin/members/transfer-leadership`), register and commit `replace`
  (`POST /admin/members/change`), verify `durable_epoch`, and call `forget` on
  `<from>` (skipped when `--keep` is passed). Re-running the same `move`
  command after an interruption resumes from the last completed step.
- **Inspecting or stopping partway:** use `--stop-after <join|catch-up|views|transfer|register|commit|forget>`
  to pause at a specific phase, and `--hold <dur>` (up to `60s`) to bound the
  commit hold window.
- **Cancelling a move (`--cancel`):** run the same `move <partition> <from> <to>`
  command with `--cancel` to drop any uncommitted pending change for that move
  and drop the learner on `<to>`. If the pending change cannot be dropped
  (already committed or owned by another change), `--cancel` refuses without
  dropping the learner.
- **Keeping the learner (`--keep-learner`):** pass `--keep-learner` with
  `--cancel` when you want to cancel the pending reconfiguration while leaving
  the caught-up learner running on `<to>` (for example, to retry after a
  maintenance window).
- **Clearing an abandoned move's learner:** if an earlier `move` was interrupted
  before commit and a learner remains on `<to>` (visible in
  `zr-ctl placement` and `zr-ctl members <partition>`), either:
  1. Re-run that exact move with `--cancel` (`zr-ctl --addr <ADMIN> move <partition> <from> <to> --at <to-admin> --cancel`), or
  2. Drop the pending change (if any) and remove the learner explicitly:
     ```sh
     zr-ctl --addr <ADMIN> drop-change <partition> --node <to> --stint <stint> --at <to-admin>
     zr-ctl --addr <ADMIN> remove <partition> <to> --stint <stint> --at <to-admin>
     ```

#### 4. Draining leadership and rebalancing a fleet

- **Drain leadership before node maintenance:**
  ```sh
  zr-ctl --addr <ADMIN> drain <node>
  ```
  Transfers leadership of every partition led by `<node>` to the highest-ranked
  caught-up member selected by `preferred_leaders`, without moving replica data.
- **Plan and apply fleet rebalancing:**
  ```sh
  zr-ctl --addr <ADMIN> rebalance --plan [--without <draining-node>...]
  zr-ctl --addr <ADMIN> rebalance --apply [--without <draining-node>...] \
    --node <id=admin> --max-moves 2
  ```
  Always review `--plan` first. `rebalance` never generates a move that would
  disconnect the peer sharing graph (an explicit `move` that would cut the graph
  requires `--yes`). Keep `--max-moves` conservative (default `2`) so bulk
  learner catch-up stays within `move_rate` and disk bandwidth budgets.

#### 5. Forgetting retired partitions (`zr-ctl forget`)

Removing or moving a replica off a node retires the local partition without
deleting its files immediately. Reclaim disk space only once a quorum has
durably advanced past the removal epoch:

```sh
zr-ctl --addr <ADMIN> forget <partition>
zr-ctl --addr <ADMIN> forget --all-safe
```

`zr-ctl forget` queries peers and verifies `durable_epoch` (requiring
`state == "active"`, `role == "member"`, and matching `stint`, never in-memory
`epoch` alone) before calling `POST /admin/members/forget`, and the retired
node itself also verifies a durable-epoch majority over peer links before
deleting data (refusing with `busy` if a majority cannot be confirmed, unless
`--force` / `{"force":true}` is passed). `forget` deletes the
retired partition's WAL, snapshots, and `learner.move`, while keeping a retired
superblock tombstone so a late-arriving peer message or restart can never
resurrect the old replica. Nodes with retired superblock tombstones detach the
retired partition's views, sinks, and tables immediately upon retirement and
restart cleanly with their full `.view(...)`, `.sink(...)`, and table `Builder`
configuration intact. Pass `--force` only when the group itself has been
decommissioned and peers are permanently gone.

#### 6. Recovering a node lost whole

When an entire node and its local disk are lost permanently across multiple
partitions:

1. Verify every partition held by the lost node still has a live quorum
   (`>= f + 1` healthy members) via `zr-ctl --addr <HEALTHY_ADMIN> placement`
   and `zr-ctl --addr <HEALTHY_ADMIN> members <partition>`.
2. Provision a replacement node (prefer a fresh `NodeId`; reusing the old
   `NodeId` is safe for data because the new learner draws a fresh `stint`, but
   over peer TLS reuse a retired `NodeId` only after the old node's certificate
   has expired or the fleet CA trust roots have been rotated, because peer TLS
   does not rely on CRLs for every peer). Because `MemberChange::Replace`
   rejects replacing a node with itself (`DuplicateNode`), `<new-node>` must be
   a distinct node id from `<lost-node>`; once `<lost-node>`'s old replicas are
   replaced elsewhere, a wiped `<lost-node>` can rejoin partitions under fresh
   stints.
3. Start the replacement node empty (with `GroupConfig::node` and a feeder link,
   or pre-formatted via `zr-ctl format --partitions ...`) — or select healthy
   surviving nodes with capacity.
4. For each affected partition, **one partition at a time** (or bounded by
   `--max-moves`), either run:
   ```sh
   zr-ctl --addr <HEALTHY_ADMIN> replace <partition> <lost-node> <new-node> \
     --at <new-admin> --peer <new-peer> --client <new-client> --admin-addr <new-admin>
   ```
   or run `zr-ctl --addr <HEALTHY_ADMIN> rebalance --plan --without <lost-node>`
   followed by `--apply`.
5. Wait for each partition to catch up and confirm `zr-ctl placement` and
   `zr-ctl health` report every group whole with no lingering learners.

#### 7. Fleet TLS naming and plain peer link boundaries

- **One TLS DNS name suffix per fleet:** assign each fleet its own distinct
  trust root or distinct certificate DNS suffix (`PeerTls::with_suffix` and
  `ServerConfig::admin_cluster_suffix`, issuing `n<node_id>.<fleet_suffix>`
  certificates). Never share one certificate suffix and root CA across two
  separate fleets.
- **`cluster_id` is an identity, not a credential:** `cluster_id` protects
  against accidental misconfiguration on plain links and pins `GroupClient`
  against mixed-fleet seeds, and over **plain (non-TLS) peer links** (or from
  an authenticated peer holding an unrevoked certificate) any sender can craft
  placement gossip frames. Run plain peer links strictly on an isolated, trusted
  private network; use mutual TLS with peer CRLs (`PeerTls::with_crls` /
  `--peer-tls-crl`) on peer and admin listeners everywhere else.
- **Partition entry sender authority and count ceiling:** holders ignore
  partition entries sent by non-members (recording only a bounded disagreement
  so the primary can still heal a poisoned peer), non-holders directly linked to
  all members of a slot refuse count-raising updates from non-members, and
  `PlacementGossip` refuses `count == u64::MAX` from wire frames and
  `fleet.hints` while reserving a `2^32` headroom below `u64::MAX`
  (`entries_dropped_not_member`, `entries_dropped_count_limit` in
  `GossipStats`).
- **Node entries are bounded:** a node keeps a node's placement entry only
  for itself, its link peers and the members that partition entries name,
  and for at most `GossipConfig::max_nodes` nodes (default 4,096;
  `GroupConfig::with_gossip_config`). It sends placement gossip only to its
  link peers. `Runtime::gossip_stats` counts what it drops:
  `nodes_dropped_unknown` (an entry for a node outside that set),
  `nodes_dropped_at_limit` (the table is at `max_nodes`) and `nodes_pruned`
  (an entry dropped after its node left the set). `nodes_dropped_unknown`
  rises for a short time while a replica joins or leaves, because its link
  peers keep its entry and their own peers do not; a steady rise means a
  peer keeps sending entries for nodes the fleet does not have. A rising
  `nodes_dropped_at_limit` means the fleet has more nodes than `max_nodes`,
  or a peer forges partition entries that name many nodes: raise `max_nodes`
  above the fleet's node count in the first case. A node whose entry is
  dropped is missing from `/admin/placement` on that node, with its
  `draining`, `caught_up` and `unheard` marks.
- **A node writes its own entry:** a node never takes its own entry from a
  peer, and takes a link peer's entry only from that peer; a relay still
  carries the entries of members it has no link to. `nodes_dropped_not_owner`
  counts the entries dropped by this rule that would have changed the marks
  held: its own entry ranked above the one it holds, or a link peer's at a
  higher version; one that differs only in its heartbeat `counter`, as peers
  that share a link peer pass on, counts in `entries_kept`. It rises for a
  moment when links come up, when a link peer's marks change and a relay
  passes them on before the peer's own push arrives, and once after a node
  restarts, while it publishes its own entry past the version its peers held
  for it; a steady rise means a peer sends entries for nodes other than
  itself. An entry for this node offered at a version far above its own
  raises the version it publishes at by at most 2^32 each time it
  publishes, and never above `u64::MAX - 2^32`. While the
  direct link to a link peer is down, a node keeps that peer's last entry
  from that peer, so the peer's marks and `counter` stop there: after
  `spread_stale` the node counts the peer as stale, though other nodes still
  hear it.

#### 8. Remedy for a placement entry pinned at the largest correction count

Each placement table entry carries a monotonic correction counter so
authoritative holders outrank stale hints. `PlacementGossip` refuses incoming
entries at `u64::MAX` (and unconfirmed jumps above `u64::MAX - 2^32`) from both
the wire and `fleet.hints` (D793). If a legacy or in-memory state ever reached
the maximum correction count (`u64::MAX`), normal primary self-correction could
not outrank it:

**Procedure:**

1. Isolate or fix the misconfigured/hostile sender (and enable peer mTLS if the
   peer network is not strictly private).
2. Stop **every** node in the fleet cleanly (`server.shutdown()` then
   `runtime.shutdown()`).
3. Delete `fleet.hints` at the root of **every** node's data directory. Do **not**
   delete the fleet block or any partition superblock (`p<NNNN>/replica/meta/`).
4. Start every node again. On startup without `fleet.hints`, every node seeds its
   table exclusively from its own authoritative partition superblocks and logs
   (and the fleet block), resetting correction counts cleanly.
