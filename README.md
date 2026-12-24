# zero-rs

[![crates.io](https://img.shields.io/crates/v/zero-rs.svg)](https://crates.io/crates/zero-rs)
[![docs.rs](https://docs.rs/zero-rs/badge.svg)](https://docs.rs/zero-rs)

A fast core engine to build applications and platforms on.

An application says what its commands, facts, state and queries are.
zero-rs does the rest:

- it routes each command to the partition that owns its key;
- it decides the command there, against the current state;
- it writes the facts the command produced to a log;
- it answers once those facts are durable.

Queries are answered from memory. Subscribers get every fact for their key,
in order. Views, snapshots and sinks follow the log on other threads, so a
partition never waits for them.

It is an embedded library first. Server mode puts the same runtime behind
network listeners, through one gateway. The gateway turns HTTP/1.1, HTTP/2,
HTTP/3, HTTPS, WebSocket, server-sent events, MQTT, SMTP and the native
protocol into the same messages and puts them through the same checks.

## Status

Version 0.4.1 is the current release.
The API is not yet stable (`0.x`, documented in [docs/API.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/API.md) and
tracked in [CHANGELOG.md](https://github.com/thezerolabs/zero-rs/blob/develop/CHANGELOG.md)). It needs Rust 1.100 or later.

What each release brought, newest first:

- **0.4.1:** dynamic QUIC/HTTP/3 memory charging, replicated `disk_state`
  with streaming checkpoint catch-up, `StateBack` unified `DiskViewStore`,
  append-only blob pin delta logs, structured operational `EventSink`,
  envelope v3 intra-record fact-position binding and authenticated Layer-2
  erased markers, lightweight `zero-rs-client` defaults (`["tls"]`), full
  protocol conformance and 20,000-seed soak stamps, and archived raw
  benchmark outputs. Some defaults and public API change; see
  [CHANGELOG.md](https://github.com/thezerolabs/zero-rs/blob/develop/CHANGELOG.md)
  and the [0.4.1 release notes](https://github.com/thezerolabs/zero-rs/releases/tag/v0.4.1).
- **0.4.0:** fixes for security and data-integrity defects found in the review of
  0.3.1: bounds on the memory a client can hold, a block cache that keeps each
  store's blocks apart, and a reported log cut. Some defaults and public API
  change; see [CHANGELOG.md](https://github.com/thezerolabs/zero-rs/blob/develop/CHANGELOG.md). Before upgrading from
  0.3.x, read the [0.4.0 release notes](https://github.com/thezerolabs/zero-rs/releases/tag/v0.4.0).
- **0.3.1 (includes 0.3.0):**
  - **Post-quantum cryptography and TLS 1.3 (`aws-lc-rs`):** workspace-wide
    migration off `ring` to `aws-lc-rs` with injectable `Entropy` (`OsEntropy` /
    deterministic `SimRng`), hybrid PQ TLS 1.3 (`X25519MLKEM768` with classical
    ECDHE fallback within TLS 1.3 on `zero-rs-server` listeners and peer links;
    lower-level `zero-rs-transport` / `zero-rs-client` compatibility builders
    also accept TLS 1.2 for legacy endpoints), 256-bit stateless PSK resumption,
    FIPS 204 `ML-DSA-65` and classical signature helpers, and atomic Dual-CA
    hot-reload.
  - **Multi-tenant scheduling, durable timers, idempotency, and live migration:**
    128-bit sortable `NamespaceId`/`KeyScopeId`/`NodeId`, non-overflowing
    `HlcClock` and causal WAL envelopes, zero-allocation per-namespace DRR fair
    queuing, disk-backed budgeted `DiskTimerWheel`, TTL-bounded Bloom+disk
    idempotency store, zero-allocation prefix index scanning, non-blocking
    `WalObserver` taps, two-phase VSR superblock rolling upgrades, standalone
    off-WAL content-addressed `BlobRef` store (`zero-rs-blob::off_wal`) and WORM
    archive callbacks, bidirectional causal WAL delta sync (`N-2..=N`),
    priority catch-up admission and 80%/90% storage watermark back-pressure, and
    quiesced per-namespace live migration with cluster-wide read-only epoch
    fencing.
  - **Zero-idle networking and broadcast fan-out:** Linux `io_uring`
    provided-buffer multishot receive, startup-probed Linux `kTLS` with
    slab-pooled fallback, encode-once `SharedFrame` WebSocket fan-out, and
    opt-in lock-free hard ingress overload shedding (`ServerBuilder::ingress_cap`:
    `503`/`Retry-After`/`1013`) on top of the always-on bounded partition
    queues.
  - **Replicated consensus groups:** Viewstamped Replication with protocol-aware
    recovery (`zero-rs-cluster`), segment-backed and layout-2 batch-file replica
    logs, direct-send peer links, replicated blob stores, and opt-in
    replicated-memory acknowledgements (`CAP_PROMISE`, `wait_durable`, and
    incarnation tracking).
  - **Online membership changes and fleet placement:** adding, removing,
    replacing, and moving partition replicas online (`zero-rs-core` placement
    engine, binary fleet block, peer placement gossip, graceful leadership
    transfer, `zr-ctl` fleet commands, and `cluster_id`-pinned client routing).
  - **Disk-backed state store and durable views:** partition state larger than
    memory via `App::tables` and `zero-rs-state` (`DiskStore` lazy-levelling
    with 15+1 parity, direct read-back, `ViewPool` readers, batched `io_uring`
    multi-range reads, and a preview checkpoint stream transfer library:
    replication groups do not yet accept the disk-backed store, issue 173),
    plus `DiskViewStore` for views larger than memory and online/offline view
    rebuilds.
  - **Multi-scope sealing, cryptographic erasure, and continuous archive:**
    two-layer block sealing (`MultiScopeKeyRing`, `BlockSealer`, `SaltResolver`,
    lazy `raise_floor` compaction re-encryption, and isolated scope
    withholding), envelope v2 per-scope sealing (`zero-rs-seal`), `CodecCtx` /
    `DecodeOutcome::Erased`, durable erasure low-water marks, and the
    hash-chained immutable partition archive (`zero-rs-archive`) with verified
    second-copy eviction and `zr-ctl archive`.
  - **Low-latency links and scale hardening:** partition-affine TCP hand-over
    (`CAP_AFFINE`), same-host shared-memory (`SHM`) ring-pair links, optional
    Linux RDMA peer links with TLS 1.3 sealing and automatic TCP fallback
    (off unless the operator opts in, and not yet measured on RDMA network
    cards; D591, issue 160),
    standalone Linux NVMe `io_uring` pass-through block store seam
    (`zero-rs-store::block`), write-unit padding,
    pipelined log writes, buffer give-back and per-edge buffer pools,
    minimum-rate back-pressure across all protocol bindings, and zero
    allocations per unkeyed in-process single-node command once warm (`0.00/cmd`
    in `zr-bench allocs`; `~2.17/cmd` on the isolated primary role, `~0.17/cmd`
    on a backup, and `~1.4–2.4/cmd` across a 3-node replicated runtime in
    `group_allocs`).
  - **Operations and verification:** live TLS/CRL and token key rotation,
    `/healthz`, `/metrics`, `/admin/*`, `zr-ctl` live and offline tools, WAL
    and blob scrubbing, automated API compatibility checks, 40 fuzz targets
    (seed-checked on every gate and fuzzed nightly; 12 initial targets recorded
    past 1M inputs in D471), Miri checks, `cargo-deny`, and deterministic
    fault-injection simulators.
- **Core engine and server mode (0.2.0):** the partitioned engine, write-ahead
  log, snapshot/view/blob stores, runtime, gateway, HTTP/1.1, HTTP/2, HTTP/3
  (QUIC), WebSocket, server-sent events, MQTT, SMTP, JMAP core envelope, and
  native protocol.

## Documentation

- [docs/ARCHITECTURE.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/ARCHITECTURE.md) — system architecture and crate layering
- [docs/GUARANTEES.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/GUARANTEES.md) — durability, ordering, replication, and isolation guarantees
- [docs/API.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/API.md) — public API inventory, stability policy, and release compatibility gate
- [docs/OPERATIONS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/OPERATIONS.md) — health, Prometheus metrics, `/admin/*` endpoints, `zr-ctl`, and runbooks
- [docs/FORMATS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/FORMATS.md) — on-disk WAL, superblock, snapshot, view, blob, and backup formats
- [docs/STATE_STORE.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/STATE_STORE.md) — disk-backed partition state store design and sizing bounds
- [docs/PLACEMENT.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/PLACEMENT.md) — multi-partition fleet placement, gossip, moves, and routing
- [docs/ERASURE.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/ERASURE.md) — per-scope sealing and cryptographic erasure design
- [docs/ARCHIVE.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/ARCHIVE.md) — hash-chained immutable partition archive design
- [docs/WIRE.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/WIRE.md) — native wire protocol, capabilities, and peer framing
- [docs/PROTOCOLS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/PROTOCOLS.md) — HTTP/1.1, HTTP/2, HTTP/3, WebSocket, MQTT, SMTP, and JMAP bindings
- [docs/SIZING.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/SIZING.md) & [docs/TUNING.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/TUNING.md) — capacity formulas, host limits, and latency tuning (rows marked `estimated` in `SIZING.md`, `STATE_STORE.md`, and `ARCHIVE.md` are derived and not yet measured on dedicated datacenter hardware; issues 159, 160, 161)
- [docs/BENCHMARKS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/BENCHMARKS.md) — reproducible benchmark method and measured numbers
- [docs/DECISIONS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/DECISIONS.md) — permanent record of every design decision and its rationale
- [CHANGELOG.md](https://github.com/thezerolabs/zero-rs/blob/develop/CHANGELOG.md), [CONTRIBUTING.md](https://github.com/thezerolabs/zero-rs/blob/develop/CONTRIBUTING.md), and [SECURITY.md](https://github.com/thezerolabs/zero-rs/blob/develop/SECURITY.md) — release history, development gate rules, and security reporting policy

## Build requirements

Building zero-rs requires Rust 1.100 or later (edition 2024, resolver 3).
Any build that includes TLS, AEAD, or signature helpers compiles `aws-lc-sys`
from C:

- **C compiler (always):** Clang, GCC, or MSVC is required to build the
  vendored AWS-LC C sources.
- **CMake:** required when enabling the `fips` feature, setting
  `AWS_LC_SYS_CMAKE_BUILDER=1`, `AWS_LC_SYS_NO_ASM=1`,
  `AWS_LC_SYS_SANITIZER=*`, or `AWS_LC_SYS_NO_PREGENERATED_SRC=1`, when
  `bindgen` is needed, or when the `cc` builder probe fails.
- **`libclang` (`bindgen`):** required on targets without pre-generated
  bindings, when enabling `fips` or `ssl`, or when setting
  `AWS_LC_SYS_EXTERNAL_BINDGEN=1` or `AWS_LC_SYS_NO_PREFIX=1`.
- **System AWS-LC auto-detection:** unless `AWS_LC_SYS_USE_SYSTEM=0` is set,
  `aws-lc-sys` searches `OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR`,
  and `pkg-config` for a compatible system AWS-LC library and links it if
  found. Set `AWS_LC_SYS_USE_SYSTEM=0` for reproducible release and CI builds
  that must compile the vendored AWS-LC sources.

## Embedded

```sh
cargo add zero-rs
```

An application implements `App`. The whole program is in
[`crates/zero-rs/examples/counter.rs`](https://github.com/thezerolabs/zero-rs/blob/develop/crates/zero-rs/examples/counter.rs):

```rust
impl App for Counter {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = u64;
    type Answer = u64;
    type Rejection = String;
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    fn decide(&self, state: &Self::State, command: &Command, ctx: &DecideCtx<'_>,
              facts: &mut Vec<Fact>) -> Result<u64, String> {
        let Command::Add(n) = command;
        if *n == 0 {
            return Err("nothing to add".into());
        }
        facts.push(Fact::Added(*n));
        Ok(state.get(ctx.key).copied().unwrap_or(0) + n)
    }

    fn apply(&self, state: &mut Self::State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        let Fact::Added(n) = fact;
        *state.entry(ctx.key.to_vec()).or_default() += n;
    }

    fn query(&self, state: &Self::State, _query: &Query, ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    // ...and how facts and replies are encoded.
}

let runtime = Runtime::builder(Counter).partitions(4).dir("data").start()?;
let handle = runtime.handle();
match handle.command("apples", Command::Add(3)).wait() {
    Outcome::Accepted { reply, .. } => println!("apples: {reply}"),
    other => println!("{other:?}"),
}
```

A `Call` is a future for any executor, and has a blocking `wait` as well.
No async runtime is imposed.

## Server mode

```toml
zero-rs = { version = "0.4", features = ["server"] }
```

```rust
let server = Server::builder(&runtime)
    .listen(Protocol::Http, "127.0.0.1:8080".parse()?)
    .listen(Protocol::Https, "127.0.0.1:8443".parse()?)
    .listen(Protocol::Native, "127.0.0.1:7070".parse()?)
    .tls(TlsSettings::from_pem_files("cert.pem", "key.pem")?)
    .configure(|c| c.edges = 4)
    .start()?;
```

`configure` also sets the server's limits, among them `max_connections` for
each edge thread and `memory_budget`, one budget shared by every connection
for what it holds for its client (1 GiB by default).

A server admits every caller until checks are installed with
`ServerBuilder::checks`: without them, whoever reaches a listener can send
commands, queries and subscriptions and store and read blobs, with no
credential. The example therefore listens on loopback. Install an
authenticating check, such as `TokenAuth` of the `auth` feature, before
listening on an address other hosts can reach (see the table of surfaces in
[OPERATIONS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/OPERATIONS.md#operational-surfaces-at-a-glance)).

With the plain binding, an application that decodes command and query names
can be used over HTTP straight away:

```sh
curl -d 5 'http://127.0.0.1:8080/c/deposit?key=alice'   # a command
curl 'http://127.0.0.1:8080/q/balance?key=alice'        # a query
curl -N 'http://127.0.0.1:8080/sub?key=alice'           # its facts, as events
curl 'http://127.0.0.1:8080/healthz'
curl --http2-prior-knowledge 'http://127.0.0.1:8080/q/balance?key=alice'
```

`cargo run -p zero-rs-bench --release --bin zr-ledger` starts a server
running the sample ledger, to try clients against, and `zr-bench h3`
measures HTTP/3 clients against a server of its own.

## Features

| Feature | What it adds |
|---|---|
| `server` | listeners and protocols over the runtime |
| `client` | the blocking client for the native protocol |
| `jmap` | JMAP over HTTP |
| `auth`, `tenancy` | checks for the gateway |
| `seal` | facts sealed at rest |
| `sinks` | delivery of the log downstream |
| `sim` | the deterministic simulator |
| `testkit` | a sample application and test helpers |
| `full` | all of the above |

None is on by default.

## Performance

**Historical `0.2.0`-era baseline (commit `a95fd7d`, measured 30 November 2026);
`0.3.x` and `0.4.x` have not yet been measured on quiet reference hardware.**
Timed runs on the shared Linux build server are suspended until dedicated
reference hardware is available (see
[TODO.md](https://github.com/thezerolabs/zero-rs/blob/develop/TODO.md)); on that shared host (1-minute load `4.54–6.66`, 24 December 2026, commit
`d7934849`), an A/B comparison against `0.2.0` (`975ab37`) recorded `28–65%`
lower in-memory `closed` medians and a `52%` lower 16-client `network` median
(`0` failed across all runs) whose cause (keyed SipHash-1-3 routing versus
hypervisor contention and clock placement) has not yet been separated.

**Clock placement:** current `zr-bench` (since commit `49e76129`, 2 December
2026) starts its closed-loop clock *before* `handle.command` is handed over, and
in the open loop from the moment each command was due, until it is answered. At
commit `a95fd7d` (30 November 2026, table below) and in the quiet-host follow-up
at commit `46f3cf3` (1 December 2026), the closed-loop clock started *after*
`handle.command` returned, omitting queue hand-over time (open-loop and network
rows already timed from due time or client send). At `46f3cf3` (1 December
2026; `eab2d4b` on macOS), in-memory closed-loop means reached `3,085,266/s`
(`4 × 64`) and `451,280/s` (`1 × 1`, `4.05 µs` median p99) on the Linux server,
`1,963,538/s` and `291,903/s` on the Mac, `1,885,464–2,385,708/s` for 16 native
clients (`depth 64, batch 64`, 4 edges) on Linux, and `0.00` heap allocations
per command in memory and on disk.

The numbers in the table below are from commit `a95fd7d` (`v0.2.0`, 30 November
2026), from a release build on an Apple M1 laptop with other applications
running, and on a Linux server, a KVM guest with 12 virtual CPUs;
[docs/BENCHMARKS.md](https://github.com/thezerolabs/zero-rs/blob/develop/docs/BENCHMARKS.md)
has the method, the `46f3cf3` and `d7934849` tables, and the raw output. They
show where that baseline stood, and are not a promise.

| Load | Log | Mac | p50 | p99 | Linux | p50 | p99 |
|---|---|--:|--:|--:|--:|--:|--:|
| one caller, one command at a time | memory | 282,475/s | 2.2 µs | 23.0 µs | 184,787/s | 1.8 µs | 22.5 µs |
| four callers, 64 commands each on their way | memory | 1,985,798/s | 113 µs | 320 µs | 1,490,014/s | 135 µs | 983 µs |
| 1,000,000 commands a second, open loop | memory | 999,977/s | 30.7 µs | 483 µs | 999,992/s, 2,426 refused | 254 µs | 55.6 ms |
| sixteen native clients over loopback | memory | 99,469/s | 135 µs | 451 µs | 58,243/s | 229 µs | 1.2 ms |
| the same, four edge threads | memory | 119,131/s | 115 µs | 385 µs | 158,721/s | 81.9 µs | 467 µs |
| sixteen HTTP/3 clients, four edge threads | memory | 68,630/s | 205 µs | 557 µs | 150,785/s | 90.1 µs | 369 µs |
| one caller, one command at a time | disk, `fsync` (`--sync os`: Mac internal SSD cache **not power-loss safe**; Linux KVM virtual disk w/ write-back cache, host flush semantics unknown) | 24,485/s | 31.7 µs | 102 µs | 4,635/s | 197 µs | 541 µs |
| one caller, one command at a time | disk, full flush (`--sync full`: Mac `F_FULLFSYNC` on internal SSD, **power-loss safe**; Linux `fdatasync` on KVM virtual disk w/ write-back cache, host flush semantics unknown) | 221/s | 4.3 ms | 6.2 ms | 4,613/s | 188 µs | 688 µs |
| 1,000,000 commands a second, open loop | disk, full flush (`--sync full`: Mac `F_FULLFSYNC` on internal SSD, **power-loss safe**; Linux `fdatasync` on KVM virtual disk w/ write-back cache, host flush semantics unknown) | 995,677/s | 25.2 ms | 48.2 ms | 999,574/s | 1.1 ms | 3.9 ms |

A full flush (`--sync full`), the default, is `F_FULLFSYNC` on macOS and
`fdatasync` on Linux; `--sync os` calls plain `fsync`. With the log on disk
every acknowledgement waits for the configured sync call, so the device and its
cache policy set what "durable" means: on the Apple M1 internal SSD,
`F_FULLFSYNC` flushes the drive's volatile cache and is power-loss safe (`4.3 ms`
p50), whereas macOS `fsync` (`31.7 µs` p50) leaves data in the drive cache and is
**not** power-loss safe; on the Linux KVM guest (`ext4` over a virtual disk
reporting a write-back cache), both `fdatasync` (`188 µs` p50) and `fsync`
(`197 µs` p50) flush only to the virtual disk, whose power-loss durability
depends on the host hypervisor's unknown cache mode (with `~2.5×` throughput
swings depending on time since the last host sync; no figure on a Linux drive
with verified power-loss protection is recorded yet). Group commit lets every command written before a
flush share it, so the throughput holds. On Linux each edge thread has
sockets of its own and serves HTTP/3; on macOS the edge threads share one
socket per TCP listener and the first serves HTTP/3, so there four edge
threads give HTTP/3 no more than one. The open loop sends from two threads:
from one, the Linux server's loop fell behind at 1,000,000 commands a
second, and from two it kept that rate with either log. In the set above
0.05% of its commands in memory were refused as overloaded; three runs
alone after the set refused none, at medians of 12.8 to 17.4 µs. On the
Mac one sending thread gives the lower median, 17 to 19 µs.

## License

MIT. Versions 0.1.0 and 0.1.1 were published under MIT OR Apache-2.0.
