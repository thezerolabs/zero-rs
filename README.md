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

Version 0.2.0 is the first version with the engine. The API is not yet
stable. It needs Rust 1.100 or later.

- **Built and tested:** the engine, the log, the stores, the runtime, the
  gateway, the HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSocket, MQTT, SMTP and
  native protocols, the JMAP core envelope, and server mode.
- **Built and tested since 0.2.0, not yet released:**
  - each partition's log replicated over a group of three or five nodes,
    by Viewstamped Replication with protocol-aware recovery
    (`zero-rs-cluster`);
  - subscriptions that resume from a position, catching up from the log
    before they go live;
  - log format 2, whose batches are chained by hash;
  - options to write the log past the page cache on Linux, and to share
    full flushes between partitions on macOS;
  - blobs scoped to a tenant, and uploads that no fact names in time
    swept away;
  - commands batched in one frame of the native protocol;
  - commands that allocate nothing once the runtime is warm;
  - counters at `GET /metrics`, and the `zr-ctl` tool;
  - twelve fuzz targets, and Miri over the code that uses `unsafe`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how it is built,
[docs/GUARANTEES.md](docs/GUARANTEES.md) for what it promises,
[docs/DECISIONS.md](docs/DECISIONS.md) for every decision and the reason
for it, and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for what it measures.

## Embedded

```sh
cargo add zero-rs
```

An application implements `App`. The whole program is in
[`crates/zero-rs/examples/counter.rs`](crates/zero-rs/examples/counter.rs):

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
zero-rs = { version = "0.2", features = ["server"] }
```

```rust
let server = Server::builder(&runtime)
    .listen(Protocol::Http, "0.0.0.0:8080".parse()?)
    .listen(Protocol::Https, "0.0.0.0:8443".parse()?)
    .listen(Protocol::Native, "0.0.0.0:7070".parse()?)
    .tls(TlsSettings::from_pem_files("cert.pem", "key.pem")?)
    .configure(|c| c.edges = 4)
    .start()?;
```

`configure` also sets the server's limits, among them `max_connections` for
each edge thread and `memory_budget`, one budget shared by every connection
for what it holds for its client (1 GiB by default).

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

`zr-bench` measures each command from the moment it is sent, or in the open
loop from the moment it was due, until it is answered. These numbers are
from a release build on an Apple M1 laptop with other applications
running, and on a Linux server, a KVM guest with 12 virtual CPUs;
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the method, every case and the
raw output. They show where the engine stands, and are not a promise.

| Load | Log | Mac | p50 | p99 | Linux | p50 | p99 |
|---|---|--:|--:|--:|--:|--:|--:|
| one caller, one command at a time | memory | 282,475/s | 2.2 µs | 23.0 µs | 184,787/s | 1.8 µs | 22.5 µs |
| four callers, 64 commands each on their way | memory | 1,985,798/s | 113 µs | 320 µs | 1,490,014/s | 135 µs | 983 µs |
| 1,000,000 commands a second, open loop | memory | 999,977/s | 30.7 µs | 483 µs | 999,992/s, 2,426 refused | 254 µs | 55.6 ms |
| sixteen native clients over loopback | memory | 99,469/s | 135 µs | 451 µs | 58,243/s | 229 µs | 1.2 ms |
| the same, four edge threads | memory | 119,131/s | 115 µs | 385 µs | 158,721/s | 81.9 µs | 467 µs |
| sixteen HTTP/3 clients, four edge threads | memory | 68,630/s | 205 µs | 557 µs | 150,785/s | 90.1 µs | 369 µs |
| one caller, one command at a time | disk, `fsync` | 24,485/s | 31.7 µs | 102 µs | 4,635/s | 197 µs | 541 µs |
| one caller, one command at a time | disk, full flush | 221/s | 4.3 ms | 6.2 ms | 4,613/s | 188 µs | 688 µs |
| 1,000,000 commands a second, open loop | disk, full flush | 995,677/s | 25.2 ms | 48.2 ms | 999,574/s | 1.1 ms | 3.9 ms |

A full flush, the default, is `F_FULLFSYNC` on macOS and `fdatasync` on
Linux. With the log on disk every acknowledgement waits for the disk, so the
drive sets the latency: `F_FULLFSYNC`, which survives a loss of power, takes
about 4.3 ms on the Mac. Group commit lets every command written before a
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
