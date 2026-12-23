# Sizing

How to estimate memory, processors, host limits, and reconnect-storm recovery
time for a zero-rs deployment, given a connection count and workload mix.

> **Maximum held to date:** **100,000** concurrent connections on one node over
> loopback, in [BENCHMARKS.md](BENCHMARKS.md) ("Connections held", commit
> `b3ad0f2`). zero-rs claims no more connections than have actually been held.
> Every example in this guide above 100,000 connections — including the
> 250,000-, 1,000,000-, and 10,000,000-connection entries — is an arithmetic
> extrapolation to size candidate hardware before measuring on it, not a proven
> holding figure.

## Units and reference machine

- Binary prefixes (`KiB` = 1,024 B, `MiB` = 1,024², `GiB` = 1,024³,
  `TiB` = 1,024⁴) are used throughout the formulas and worked examples. Linux
  `/proc/meminfo` labels 1,024-byte kibibytes as `kB`, so its reported ~8.5 kB
  pair slab growth equals 8.5 KiB (4.25 KiB = 4,352 B per socket end).
- Every `measured` input below comes verbatim from the Linux server recorded in
  [BENCHMARKS.md](BENCHMARKS.md): **AMD EPYC, 12 virtual CPUs of a KVM guest,
  47 GiB RAM, Linux 6.8, ext4 on a KVM virtual disk with write-back cache
  (`fdatasync` / `fsync` host cache flush and power-loss semantics unknown),
  Rust 1.100.0, release profile (`opt-level = 3`, thin LTO, 1 codegen unit)**.
  Connection measurements ran over loopback with server and holder sharing that
  host (2 Dec 2026 at `b3ad0f2`, and 8 Dec 2026 at `6c7ab3cd` / `d7934849` for
  0.3.0 per-protocol RSS and post-exchange buffer give-back); throughput
  measurements ran on 1 Dec 2026.
- Every input tagged `estimated` has not yet been measured in a committed
  benchmark run on current `HEAD`. Replace it with measurements from your own
  hardware and workload using the commands at the end of this guide.

## Inputs

| Symbol | Quantity | Value / range | Status | Source |
| :--- | :--- | :--- | :--- | :--- |
| `m_native` | Fresh idle native plain TCP connection (user RSS) | `1,603 B` at 100k (`1,608 B` at 50k, `1,639 B` at 10k; `1,878 B` at 100k on `d7934849`) | `measured` | `BENCHMARKS.md`, commits `b3ad0f2` & `d7934849`, Linux server (loopback) |
| `m_tls` | Fresh idle native TLS 1.3 connection (user RSS; `TLS13_AES_256_GCM_SHA384`, X25519, ECDSA P-256) | `10,163 B` at 100k (`10,186–10,189 B` at 50k, `10,343–10,362 B` at 10k; `9,893 B` at 20k on `6c7ab3cd`) | `measured` | `BENCHMARKS.md`, commits `b3ad0f2` & `6c7ab3cd`, Linux server (loopback) |
| `m_native_pre` | Native plain TCP post-exchange RSS **before** 1 KiB buffer give-back (unchanged 20 s later) | `241,847 B` after 60,000 B (10k); `261,874 B` after 65,000 B (10k) / `261,773 B` (50k); `133,162–133,368 B` after 65,536 B (10k–100k; `133,238 B` at 100k) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server (loopback) |
| `m_tls_pre` | Native TLS 1.3 post-exchange RSS **before** TLS internal buffer give-back | `192,644–192,985 B` after 60,000 B (10k–50k); `227,496–228,729 B` after 65,536 B (10k–50k; 100k not held) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server (loopback) |
| `m_native_post` | Native plain TCP idle RSS 10 s after a 60–65 KiB exchange with 1 KiB give-back (`buffer_pool = 0`) | `1,962 B` after 60,000 B (`-9 B` vs fresh `1,971 B`); `2,038 B` after 65,536 B (`+72 B` vs fresh `1,966 B`), 10k held | `measured` | `BENCHMARKS.md`, commit `d7934849`, Linux server (loopback) |
| `m_tls_post` | Native TLS 1.3 idle RSS 10 s after a 60–65 KiB exchange with idle TLS buffer reclaim (`buffer_pool = 0`) | `16,367 B` after 60,000 B (`+6,329 B` vs fresh `10,038 B`); `16,848 B` after 65,536 B (`+6,810 B` vs fresh `10,038 B`), 10k held | `measured` | `BENCHMARKS.md`, commit `d7934849`, Linux server (loopback) |
| `m_http1` | Fresh idle HTTP/1.1 connection (user RSS) | `6,855 B` at 20k | `measured` | `BENCHMARKS.md`, commit `d7934849`, Linux server (loopback) |
| `m_ws` | Fresh idle WebSocket connection (user RSS) | `7,422 B` at 20k | `measured` | `BENCHMARKS.md`, commit `6c7ab3cd`, Linux server (loopback) |
| `m_mqtt` | Fresh idle MQTT 3.1.1 connection (user RSS) | `1,911 B` at 20k | `measured` | `BENCHMARKS.md`, commit `6c7ab3cd`, Linux server (loopback) |
| `m_sub` | Fresh idle native connection with 1 subscription (user RSS) | `3,508 B` at 20k | `measured` | `BENCHMARKS.md`, commit `6c7ab3cd`, Linux server (loopback) |
| `m_kern` | Kernel slab per TCP socket end (half of ~`8.5 KiB` loopback pair growth in `/proc/meminfo` `Slab`) | `~4,352 B` (`4.25 KiB`) | `measured` (pair) / `estimated` (single end) | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `M_base` | Base server process RSS before connections or app state (4 partitions in memory) | `~85 MiB` (`Frugal`) / `~102 MiB` (`Latency` with `prefault`) | `measured` | `TUNING.md`, Linux server (`zr-bench closed`) |
| `M_budget` | Default shared inbound/outbound buffer budget (`ServerConfig::memory_budget`) | `1 GiB` (`1 << 30` B) | `code default` | `crates/server/src/config.rs` |
| `M_reserve` | Default part of the budget that input still arriving may not take (`ServerConfig::memory_reserve`) | `None` → `M_budget / 4` (`256 MiB`) | `code default` | `crates/server/src/config.rs` |
| `M_share` | Default per-connection buffer share (`ServerConfig::connection_share`) | `None` → `largest_frame()` (~`64 MiB` with `64 MiB` blob frame) | `code default` | `crates/server/src/config.rs` |
| `M_pool` | Default per-edge fixed `16 KiB` block buffer pool (`ServerConfig::buffer_pool`) | `0` (disabled; when set, charged as a whole to `memory_budget`) | `code default` | `crates/server/src/config.rs` |
| `t_accept_plain` | Server CPU to accept a plain TCP native connection and answer one 4 B query | `98–151 µs` (19 runs; 4-thread holder rate `9,758–18,690/s`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_accept_tls` | Server CPU to accept a TLS 1.3 connection (full ECDSA P-256) and answer one 4 B query | `314–347 µs` (7 runs; 4-thread holder rate `3,435–4,167/s`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_hs_full` | TLS 1.3 full ECDSA P-256 handshake CPU alone | `178–217 µs`, mean `194 µs` (6 × 20,000) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_hs_resumed` | TLS 1.3 resumed handshake CPU alone | `175–207 µs`, mean `188 µs` (6 × 20,000) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_hs_rsa` | TLS 1.3 full RSA-2048 handshake CPU | `645–670 µs`, median `650 µs` full (`X25519MLKEM768`, 3 × 2,000); `162–174 µs`, median `166 µs` resumed (`3.9×` reduction, 3 × 5,000) | `measured` | `BENCHMARKS.md` (`D904`), Linux server (`#404`) |
| `t_ping` | Server CPU to answer one native plain TCP keep-alive ping | `19.6–21.5 µs` (10k), `22.4–23.5 µs` (50k), `21.2–22.9 µs` (99,996 held, 7 clean runs; `25.4–29.8 µs` on 4 busy/slow runs); use `22 µs` baseline | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_ping_tls` | Server CPU per keep-alive ping over TLS / WebSocket / MQTT | Use `t_ping` (`22 µs`) as a lower bound; TLS record framing adds overhead | `estimated` | Not yet measured |
| `c_idle` | Silent idle server CPU per edge (flat at 10k and 100k held) | `0.015–0.020` cores (`15–20 ms/s`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_storm_plain` | Server CPU per connection in a 50k plain TCP storm (32 threads ≤ 128 backlog) | `78.0–80.6 µs` (1 edge, wall `3.52–3.59 s`); `112.0–133.0 µs` (4 edges, wall `1.61–2.05 s`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_storm_tls` | Server CPU per connection in a 50k TLS 1.3 storm (full ECDSA P-256, 32 threads ≤ 128 backlog) | `251.8–275.8 µs` (1 edge, wall `10.87–13.15 s`); `304.2–360.8 µs` (4 edges, wall `4.49–5.42 s`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `r_part_mem` | 4-partition closed-loop command rate, in memory (`4 × 64`, sample ledger) | `2,976,722–3,274,480 cmd/s`, mean `3,085,266/s` | `measured` | `BENCHMARKS.md`, commit `46f3cf3`, Linux server |
| `r_part_dur` | 4-partition closed-loop command rate, durable (`--sync full` / `fdatasync`, KVM virtual disk w/ write-back cache, host flush & power-loss semantics unknown, 16 rounds) | `185,171–607,886 cmd/s`, mean `354,454/s` | `measured` | `BENCHMARKS.md`, commit `46f3cf3`, Linux server |
| `r_net_d1` | Network native rate, depth 1, 16 clients, 4 edges, in memory | `185,373–202,558 cmd/s`, mean `194,138/s` | `measured` | `BENCHMARKS.md`, commit `46f3cf3`, Linux server |
| `r_net_batch` | Network native rate, depth 64 batch 64, 16 clients, 4 edges, in memory | `1,885,464–2,385,708 cmd/s`, mean `2,092,737/s` | `measured` | `BENCHMARKS.md`, commit `46f3cf3`, Linux server |
| `t_req` | Edge-thread CPU per active native request (`schedstat`, 4 edges × 4 partitions, in memory) | `20.10 µs/req` at depth 1 (`16` clients, `90,315/s`, `82%` sys); `1.79 µs/req` at depth 64 unbatched (`1,303,631/s`); `1.52 µs/req` at depth 64 batch 64 (`1,369,932/s`) | `measured` | `BENCHMARKS.md` (`D901`), Linux server |
| `r_busy_4` | 4 busy plain TCP connections (4 B queries, 1 edge, 10 s) | `34,768–66,836 req/s` (0 held, p50 `53.1–59.1 µs`, p99 `152.7–948.4 µs`); `54,551–67,316 req/s` (99,996 held, p50 `51.7–55.0 µs`, p99 `161.5–432.1 µs`) | `measured` | `BENCHMARKS.md`, commit `b3ad0f2`, Linux server |
| `t_delivery` | Edge CPU per delivered subscription push | `~15 µs` (range `5–25 µs`) | `estimated` | Not yet measured |
| `t_sweep` | Idle-sweep latency effect on active traffic closing 100k sockets | Unmeasured; keep timeouts staggered when clients connect in bulk | `estimated` | Not yet measured |
| `B_listen` | Default listen backlog per socket (`ServerConfig::listen_backlog`, range `1..=65,535`) | `128` (`128 × E` aggregate across `E` edges via `SO_REUSEPORT` on Linux) | `code default` | `crates/server/src/config.rs` |
| `N_max_edge` | Default `ServerConfig::max_connections` **per edge** | `100,000` | `code default` | `crates/server/src/config.rs` |
| `C_sess` | Default TLS server session cache capacity (`TlsSettings::session_cache_size`) | `4,096` entries | `code default` | `crates/transport/src/tls.rs` |

Internal connection table entry sizes are verified on 64-bit builds to stay at
or below `440 B` (`Conn` and table `Entry`) and `296 B` (`QConn`).

> **Note on the slow kind of run:** In `BENCHMARKS.md`, occasional single-edge
> busy runs dropped to `27,376–40,816 req/s` (and a few ping runs rose to
> `25.4–29.8 µs`) whether 0, 1,000, or 99,996 connections were held. Until
> characterized on dedicated hardware, reserve CPU headroom for variance.

---

## Memory

### Total node memory

```text
M_total = M_os
        + M_base
        + f_snap * S_app
        + M_active
        + M_link
        + sum_p( N_p * m_p )
        + N_total * m_kern
        + M_sock_buf
        + M_headroom
```

Where:

- `M_os`: OS kernel, page cache margin, monitoring agents, and non-server
  daemons (typically `2 GiB` on small nodes, `4–8 GiB` on 128 GiB nodes; add
  more if durable logs depend on page-cache reads).
- `M_base`: base zero-rs process RSS (`~85 MiB` `Frugal`, `~102 MiB` `Latency`
  with `prefault`).
- `S_app`: in-memory size of `App::State` across all partitions on the node.
- `f_snap`: snapshot multiplier:
  - **`f_snap = 2`** when `RuntimeConfig::snapshot_every > 0` (the default is
    `100,000`). A background follower maintains a second copy of `App::State`
    and applies every fact a second time so partitions never pause to serialize
    a snapshot. Measured at 2.01 at steady state (docs/BENCHMARKS.md,
    "Snapshot memory"). While the follower writes a snapshot it also holds
    the encoded state, which took the peak to about 2.65 there, so leave
    room for one encoded copy of the largest partition's state on top.
  - **`f_snap = 1`** when `RuntimeConfig::snapshot_every = 0` (snapshots
    disabled). Applications declaring kernel tables require
    `snapshot_every > 0`, so they always pay `f_snap = 2`.
- `M_active`: peak in-flight request/response buffer memory, bounded by
  `ServerConfig::memory_budget` (default `1 GiB`).
  - When `ServerConfig::buffer_pool > 0`, each edge reserves one contiguous slab
    of `16 KiB` blocks (`E * buffer_pool <= memory_budget`), charged as a whole
    to `memory_budget` at start. Pooled idle plain TCP connections hold **0**
    blocks and **0** keep buffers.
  - When `ServerConfig::buffer_pool = 0` (default), unpooled plain TCP shrinks
    emptied queues back to `1,024 B` (`KEEP_CAPACITY`, `KEEP_OUTPUT`,
    `KEEP_OUT`), and active bursts are charged per connection up to
    `memory_budget`.
- `M_link`: unpooled TCP/TLS transport-link buffers (receive and send queues
  plus outbound link staging) held outside `memory_budget` once the budget is
  full:
  `M_link <= min(E * link_cap, N_tcp * (link.recv + link.send + 64 KiB))`.
  With default `LinkLimits`, an unpooled TCP connection can hold up to
  `~576 KiB` (`262,144 B` send + `262,144 B` recv + `64 KiB` staging; or up to
  `~640 KiB` per D213 including one `64 KiB` read past `link.recv`, up to
  `327,679 B` recv) outside `memory_budget` once the budget is full; it is now
  hard-bounded per edge by `ServerConfig::link_memory` /
  `ServerConfig::link_cap()` (default
  `max(memory_budget / 4 / edges, 2 * (link.recv + link.send + 64 KiB))`; `0` extra
  for pooled plain TCP / `kTLS` links when `ServerConfig::buffer_pool > 0`,
  D799).
- `sum_p( N_p * m_p )`: idle userspace connection memory across protocol kinds
  `p ∈ {native, tls, http1, ws, mqtt, sub}`.
- `N_total * m_kern`: kernel socket slab (`N_total = sum_p N_p`,
  `m_kern ≈ 4,352 B` per single socket end; multiply by 2 on loopback tests
  where both server and client live on one machine).
- `M_sock_buf`: extra kernel TCP receive/send memory for **active** (non-empty)
  socket queues. Truly idle sockets with empty queues sit near `m_kern`, while
  busy or slow-draining sockets grow up to Linux's `tcp_rmem` / `tcp_wmem`
  autotuning limits.
- `M_headroom`: operating reserve (`>= 20%` of total RAM) for allocator slack,
  compaction spikes, kernel reclaim lag, and failover bursts.

### Idle retention caveat (plain TCP vs TLS)

Before buffer give-back, touching each connection with a single 60–65 KiB
exchange inflated idle RSS by more than 20×–160× (`261,874 B` plain after
65,000 B; `228,729 B` TLS after 65,536 B).

- For **plain TCP**, current code shrinks emptied buffers back to `1 KiB`
  (or `0` when pooled via `ServerConfig::buffer_pool`). Measured at 10,000
  connections (`d7934849`, `buffer_pool = 0`), RSS 10 s after a 60,000 B or
  65,536 B exchange returned to `1,962 B` and `2,038 B` per connection (within
  `72 B` of fresh, down more than 98% from pre-give-back).
- For **TLS 1.3**, `rustls` internal read/write buffers are capped by
  `LinkLimits::DEFAULT` (`256 KiB` recv and send) and current code enables idle
  TLS buffer reclaim once buffers drain. Measured at 10,000 connections
  (`d7934849`, `buffer_pool = 0`), RSS 10 s after a 60,000 B or 65,536 B
  exchange dropped by more than 91% (from `192,985–228,729 B` to
  `16,367–16,848 B`), leaving `+6,329 B` to `+6,810 B` residual above fresh
  `10,038 B`. Budget at least `m_tls_post ≈ 16.5 KiB` per TLS socket for
  workloads with 64 KiB exchanges, and measure larger payload sizes on your
  target hardware.

### What `memory_budget` counts

`ServerConfig::memory_budget` (`M_budget`) is shared by every edge, and each
connection may hold at most its share of it (`ServerConfig::connection_share`).
Counted against it are:

- the bodies of requests still arriving, uploads among them, on every HTTP
  version, and on HTTP/2 and HTTP/3 the head kept with each
  (`HttpRequest::head_bytes`: its method, path, authority and header fields,
  plus `64 B` for each field its list has room for);
- on HTTP/3, the part of a header section that has arrived;
- what a web binding keeps for a request while one of its steps waits on the
  gateway, and the events an event stream is sent before its response begins
  (`GatewayHandler::with_max_pending_events`);
- WebSocket messages, native frames and MQTT packets still arriving, and the
  content of mail being received, with the input an SMTP connection holds back;
- on an MQTT connection, the password it connected with, `64 B` for each push
  that waits for its PUBACK and, for a session that is not kept (clean session),
  its client identifier (up to `65,535 B`) and the filters of its subscriptions,
  `64 B` each beside the filter;
- each MQTT session that is kept: `128 B`, `16 B` for the caller, its client
  identifier, and `64 B` for each subscription beside its key, from when it is
  kept until it ends, after its connection has gone too;
- the key of each subscription, for as long as it lasts;
- output waiting for clients that read slowly, on every protocol;
- the buffers of TCP links (`ServerConfig::link`, and up to `64 KiB` on the way
  to the socket) and of shared-memory links, as far as the share has room, plus
  each accepted shared-memory connection's mapping (`2 * shm_ring_bytes + 4096`
  bytes, held directly against `memory_budget` rather than `connection_share`
  until the connection ends; refused and counted in `closed_at_limit` when full).
  Once `memory_budget` is full, unpooled TCP/TLS link buffers remain accounted
  outside `memory_budget` as `M_link` above and are hard-bounded per edge by
  `ServerConfig::link_memory` / `ServerConfig::link_cap()` (`0` extra for
  pooled plain TCP / `kTLS` links when `ServerConfig::buffer_pool > 0`; D799),
  so `M_active <= memory_budget` still holds;
- each edge's `ServerConfig::buffer_pool`, charged whole as the server starts
  (`E * buffer_pool <= M_budget`, or the server does not start);
- what QUIC holds for each HTTP/3 client, from the moment the client is taken
  in, before its handshake: `M_conn` for its connection and `M_stream` for each
  stream it opens, while data may still arrive on it ("QUIC memory" below).

What clients send ahead of the server may not take all of it. Request bodies
still arriving with the heads kept with them, HTTP/3 header sections, native
frames, MQTT packets and WebSocket messages still arriving, the content of
mail being received, and what QUIC holds for HTTP/3 clients are input: they
grow only while `M_reserve` (`ServerConfig::memory_reserve`, a quarter of the
budget by default) stays free, and past that they are refused as a full
budget refuses them (503, a reset stream, `Overloaded`, 1013, 452, a closed
MQTT connection, a refused QUIC connection or stream). Everything else may
take the reserve: answers and other output, subscription keys, MQTT sessions,
link buffers and requests that arrive whole. However many clients
hold bodies open, the server still has `M_reserve` to subscribe, take whole
commands and answer on connections it holds. HTTP/3 is the exception: a new
HTTP/3 client, and each stream it opens, is charged as input ("QUIC memory"
below), so while input has taken the rest of the budget, those are refused
too:

```text
input held <= M_budget - M_reserve
```

Not counted, and bounded per connection instead: what a connection holds only
while its edge works on it, one HTTP/2 header block arriving at a time, the
head of an HTTP/1.1 request whose body is arriving (read from at most
`H1Config::max_head_bytes`, `16 KiB`), and the part of a packet the TCP reader
holds.

### Whole-body HTTP/2 and HTTP/3 uploads

HTTP/2 and HTTP/3 carriers buffer a full request body before dispatching it to
the application handler (bounded per connection by `connection_share` and
across the server by `memory_budget`). The head of each such request is kept
too, and charged with its body: its method, path, authority and header fields,
plus `64 B` for each field the list has room for (`HttpRequest::head_bytes`).
For `C_up` concurrent uploads of average size `B_up` with heads of `H_up`:

```text
M_budget >= C_up * (B_up + H_up) + M_reply_slack
M_share  >= max_allowed_upload_bytes + H_up
```

Before a body is kept while the rest of it arrives, the caller is judged by
the request's head: the gateway's size limits and its `Authenticate`, `Tenant`
and `Authorize` checks run on the message the binding makes of it (the plain
binding's `POST /c`, `/q`, `/s` and `/blobs`; the JMAP and admin bindings judge
every head). A caller they refuse holds none of its body. A server with no such
check lets any client hold bodies up to `connection_share`. With the defaults,
`(M_budget - M_reserve) / M_share` connections, 11, fill what input may take:
uploads that arrive in pieces are then refused 503 until they let go, while
whole requests, subscriptions and answers go on in the reserve. On a public
listener with no credential check, also set `max_connections_per_address` and
lower `connection_share`, as below.

A native connection judges the caller of a `STORE_BLOB` that arrives in pieces
the same way, by the request id and credential at the front of the frame,
before it keeps the blob; a caller the checks refuse holds none of it. A
`MESSAGE` or a `MESSAGE_BATCH` is judged when it has all arrived, so a caller
nobody has judged holds at most one frame on each native connection:
`WireConfig::max_frame` (`1 MiB + 16 KiB`) or `max_batch_frame`
(`4 MiB + 64 B`), charged as it arrives.

Output a client has not taken is charged too, and is kept only while the
client takes it fast enough. The minimum rate (`H2Config::min_rate`, `1,024 B/s`
by default, and the same for HTTP/1.1, HTTP/3, native, MQTT and SMTP) is
raised for a connection that holds more: what it holds must be able to drain
within the carrier's `drain_time` (`H1Config`, `H2Config`, `H3Config`,
`WireConfig`, `MqttConfig` and `SmtpConfig`, `600 s` by default), so a client
owed `16 MiB` must
take about `28 KB/s` of it at first, and one that holds a whole `64 MiB`
share about `112 KB/s`. A client slower than that is given up after about one
stall timeout (`30 s`). So a slow reader holds `S` bytes for at most about
`30 s` while `S > min_rate × drain_time` (about `600 KiB`), and the last
`600 KiB` for at most `drain_time`. Raise `drain_time` for clients that must
fetch large responses over slow links; `0` turns the raise off.

What is not charged is bounded per connection: one header block arriving at a
time, at most `H2Config::max_header_block_size` (`64 KiB`) on HTTP/2, the head
of an HTTP/1.1 request whose body is arriving (`16 KiB`), and the part of a
packet the TCP reader holds (`64 KiB`). HTTP/3 charges the part of a
HEADERS frame that has arrived as it arrives.

The default share is `largest_frame()`, `~64 MiB`: room for the largest request
to arrive or the largest answer to leave, one at a time (it was twice that
before 0.4.0). One connection then holds up to four `16 MiB` uploads of the
plain binding at once, or one `64 MiB` native blob; a client or a proxy that
sends more at once over one connection sees the rest refused 503 (`Overloaded`
on the native protocol) and tries again, or the operator raises
`connection_share`. On public-facing servers where one slow client must not
monopolize the budget, lower `ServerConfig::connection_share` explicitly to
your application's actual maximum request size plus framing headroom.


### QUIC memory

What QUIC holds for HTTP/3 clients is charged to `M_budget`, as input, so it
leaves `M_reserve` free, and within a part of its own, `M_quicpart`
(`quic_memory`, half of what input may take by default), so it leaves the rest
of input to the other protocols. Instead of pre-charging every stream and
handshake for worst-case fragmented datagrams (D641–D643), `QuicEndpoint`
now uses **dynamic charging** (D809, #501): each connection pays a fixed base
(`M_conn`: `48 KiB` state including up to `BASE_CRYPTO_FRAMES = 8` handshake
`CRYPTO` frames and `BASE_STREAM_SLOTS = 512` stream slots, plus a `16 KiB`
pre-charged local dynamic buffer quantum, plus `STREAM_SLOT_BYTES = 32 B` per
pre-allocated stream slot `2 * max_bidi_streams + max_uni_streams` past `512`),
and each open stream pays `M_stream = 1 KiB` while data may still arrive on it.
Out-of-order stream data is drained into an unordered `StreamRecvBuf` that
coalesces adjacent and overlapping segments while keeping
`PARKED_RECEIVE_WINDOW = 8` inside the protocol library and bounding drained
bytes plus released credits via `drain_room()`; dynamic inbound buffering,
disjoint gap entries (`MAX_STREAM_GAPS = 1,024` per stream at
`GAP_ENTRY_OVERHEAD = 256 B` plus segment capacity), excess handshake `CRYPTO`
frames past `BASE_CRYPTO_FRAMES = 8` (up to `MAX_EXCESS_CRYPTO_FRAMES = 2,048`
at `CRYPTO_FRAME_BYTES = 288 B`), and unacknowledged outbound bytes
(`send_unacked`) beyond unused local quantum are charged dynamically against
`M_quicpart` and `M_budget`. Datagrams longer than `1,472` bytes are dropped.

```text
M_conn     = 48 KiB + 16 KiB + 32 B * max(0, 2 * max_bidi + max_uni - 512)
                                                                       (QuicConfig::connection_memory)
M_stream   = 1 KiB                                                     (QuicConfig::stream_memory)
M_quic     = sum over clients of (M_conn + M_stream * streams open + dynamic_over_quantum)
             <= M_quicpart
M_quicpart = quic_memory, or (M_budget - M_reserve) / 2                (ServerConfig::quic_part)
```

A client there is no room for is refused as when the endpoint is full; a stream,
with `H3_REQUEST_REJECTED`, before anything that arrived on it is kept, and the
client may send the request again. Both are counted in
`zr_memory_refused_total`, with `reason="share"` when `M_quicpart` is full and
`reason="budget"` when the budget has no more room for input.

| Settings (`ServerConfig::default().quic`) | Value |
|---|---|
| `receive_window`, `send_window`, `stream_receive_window` | `256 KiB` each (`QuicConfig::default` has `1 MiB`, `1 MiB`, `256 KiB`) |
| `max_bidi_streams`, `max_uni_streams` | `32`, `8` (HTTP/3 needs three one-way streams; `QuicConfig::default` has `128`, `100`) |
| `retry_above` | `16` handshakes in progress on each edge |
| `M_conn` | `64 KiB` (`48 KiB` state + `16 KiB` local dynamic quantum) |
| `M_stream` | `1 KiB` |
| `M_quicpart` for each GiB of `M_budget` | `384 MiB` |
| Idle client (3 HTTP/3 control streams, 0 requests) | `67 KiB` base (`5,868` clients per GiB of `M_budget`; `6,144` bare 0-stream connections) |
| Active client (3 control streams + 1 request stream) | `68 KiB` base (`5,782` clients per GiB of `M_budget`) |
| Max-stream client (`32 + 8 = 40` streams, idle buffers) | `104 KiB` base (`3,780` clients per GiB of `M_budget`) |
| Dynamic gap bound per stream | `MAX_STREAM_GAPS = 1,024`, `GAP_ENTRY_OVERHEAD = 256 B` (+ segment capacity) |
| Dynamic handshake `CRYPTO` bound | `BASE_CRYPTO_FRAMES = 8`, `MAX_EXCESS_CRYPTO_FRAMES = 2,048`, `CRYPTO_FRAME_BYTES = 288 B` |
| Unordered drain window guard | `PARKED_RECEIVE_WINDOW = 8`, bounded by `drain_room()` |
| Unvalidated spoofed handshakes per edge | `16 * M_conn = 1 MiB` |
| Throughput of one connection, `receive_window` per round trip | about `256 MiB/s` at `1 ms`, `5 MiB/s` (`42 Mbit/s`) at `50 ms` |

Because active buffers and non-adjacent gaps charge dynamically only while held,
idle and lightly loaded HTTP/3 clients fit over 50× more connections per GiB
than D641–D643 while adversarial non-adjacent stride-2 gap senders still hit
`M_quicpart` and `M_budget` bounds (`crates/server/tests/quic_memory.rs` checks
process RSS stays within budget plus `8 MiB`). Clients that send large bodies
or hold many unacknowledged outbound bytes draw additional `16 KiB` quanta from
`M_quicpart` until drained or acknowledged. Lower `quic.max_bidi_streams` to
bound one client's stream count, and raise `receive_window` / `send_window` for
high-BDP links.

---

## Processors

Assign disjoint CPU cores to **edge threads** (`E`), **partition threads**
(`P`), **background / snapshot follower work**, and **OS / NIC interrupts**. See
[TUNING.md](TUNING.md) for `Frugal` vs `Latency` profile behavior (`Latency`
pins and busy-spins each thread at 100% core utilization).

### Edge cores (`C_edge`)

```text
C_edge = C_accept + C_req + C_delivery + C_ping + C_idle

where:
  C_accept   = r_acc_plain * t_accept_plain + r_acc_tls * t_accept_tls
  C_req      = r_req * t_req
  C_delivery = r_pub * S_avg * t_delivery
  C_ping     = sum_p( N_p / I_p * t_ping_p )
  C_idle     = E * c_idle
```

- `r_acc_plain`, `r_acc_tls`: steady-state new connections per second (plain
  and TLS).
- `r_req`: active requests per second; `t_req`: edge-thread CPU per request
  (`schedstat`, 4 edges × 4 partitions, in memory, `D901`). For unbatched
  depth-1 native calls with 16 clients (`90,315/s`), edge threads measured
  `20.10 µs/req` (`82%` kernel syscall/epoll wake-up cost). At **unbatched**
  `depth 64` (`1,303,631/s`), edge CPU drops `11.2×` to **`1.79 µs/req`** —
  the bulk of the reduction comes from **pipelining depth** amortizing
  epoll/socket wake-ups, not frame batching. Adding `batch 64` (`depth 64,
  batch 64`, `1,369,932/s`) trims edge CPU a further `15%` to `1.52 µs/req`.
  Across 16-client open-loop runs at `50k`, `100k`, and `150k req/s`, edge CPU
  fits `~0.50` cores fixed wake-up cost across 4 edges plus `~2.57 µs/req`
  incremental (`1.73 ms/s` across 4 edges when holding 16 silent connections).
- `r_pub`: published facts per second that match subscriptions; `S_avg`: mean
  subscribers per matching key; `t_delivery`: edge CPU per pushed frame
  (`~15 µs` `estimated`, range `5–25 µs`).
- `I_p`: keep-alive ping interval in seconds for protocol `p`:
  - Native TCP: `WireConfig::idle_timeout = 60 s` default; `zr_client` defaults
    to `20 s` (capped at `idle_timeout / 3`, sent while a call waits unless the
    caller invokes keep-alive/ping). Raising `WireConfig::idle_timeout` to
    `180 s` together with `Client::set_keepalive` (`I = 60 s`) cuts ping CPU by
    **3×**; raising both to `540 s` / `180 s` cuts it by **9×** (raising
    `idle_timeout` alone leaves `zr_client` at its `20 s` default).
  - HTTP/1.1: `H1Config::idle_timeout = 60 s` default, no periodic ping (`1 / I = 0`).
  - WebSocket: `WebLimits::keep_alive = 15 s` default (closes after 2 missed pongs).
  - MQTT: `1.5 × min(keep_alive, max_keep_alive)` (at most `450 s` at the
    default `max_keep_alive = 300 s`), or `MqttConfig::idle_timeout` (`60 s`
    default) when the client connects with `keep_alive = 0`.
- Target **`C_edge / E <= 0.65`** at peak steady state so edge threads absorb
  short bursts, idle sweeps, and run-to-run variance without queuing latency.

### Partition cores (`C_part`) and follower cost

```text
C_part >= r_cmd / r_per_part
```

- On the reference 4-partition Linux server (`46f3cf3`), sample ledger
  throughput averaged `~771k cmd/s` per partition in memory (`3,085,266 / 4`)
  and `~88.6k cmd/s` per partition durable with `--sync full` on a virtual disk
  (`354,454 / 4`). Durable throughput is dominated by `fsync` latency; always
  measure with your actual command handler and disk.
- With `snapshot_every > 0`, reserve additional CPU capacity for the snapshot
  follower thread(s) re-applying committed facts to the standby state copy and
  writing snapshot files to disk.

### OS, NIC, and auxiliary reserve (`C_os`)

Reserve at least **`2` cores** on an 8-core host and **`15–20%`** of cores on
larger hosts (`6+` cores on a 32-core host) for Linux softirq/ksoftirqd packet
processing (RSS/RPS), TLS/crypto housekeeping, replication I/O, snapshots, and
monitoring. All committed `BENCHMARKS.md` numbers ran on loopback, so real NIC
softirq overhead must be measured on your target network.

---

## Host, socket, and engine limits

### File descriptors

Each live client socket consumes one file descriptor on the server (two under
shared-memory wake descriptors), plus listen sockets, epoll/`io_uring`
instances, `eventfd` doorbells, WAL/snapshot/view/state files, and replication
peer links. Linux server startup enforces a strict fail-closed floor
(`crates/server/src/open_files.rs`):

```text
FD_required = E * (max_connections * fds_per_conn + L + 2)
            + 32 + 8 * P + (2 + 4 * R_peers  when group links are active)

FD_server   >= FD_required + 1,024   (recommended operator headroom)
```

where `E` is `edges`, `L` is configured listeners (including any SHM Unix
listener), `P` is partitions, and `R_peers` is remote replication peers. Leave
at least `1,024` extra descriptors above `FD_required` in production service
units for operator tooling, rolling certificate/CRL reloads, and background
compactions.

For single-host **loopback** testing where both ends live in separate processes
on one host, each process needs `>= N_total + overhead`, and the kernel system
limit `fs.file-max` needs **`>= 2 * N_total + 65,536`**. Set `LimitNOFILE` (or
`ulimit -n`) for both processes.

### Ephemeral ports and source addresses

A single client IP dialing one `(destination_ip, destination_port)` pair is
bounded by `net.ipv4.ip_local_port_range` (Linux default `32768–60999` =
**28,232** ports; widened `1024–65535` = **64,512** ports, ~**60,000** usable
after `TIME_WAIT` and reserved services):

```text
source_ips_needed = ceil( N_total / (ports_per_ip * dst_ports) )
```

Above ~**60,000** connections from one client host to one server address:port,
either bind extra server listener ports/addresses (as `scripts/connections.sh`
does automatically at `16,000` connections per listener), add client source IP
addresses, or spread connections across multiple holder machines.

### Connection tracking (`nf_conntrack`)

Stateful firewalls (`iptables`/`nftables` NAT or state rules) track every TCP
flow in `nf_conntrack`, which caps out quickly (often `65,536` or `262,144` by
default) and drops packets silently once full. Either raise
`net.netfilter.nf_conntrack_max` above `N_total` (with a proportional hash table
size) or bypass tracking for server listener ports using `NOTRACK` / `raw`
table rules.

### Listen backlog and TCP keep-alive

`ServerConfig::listen_backlog` defaults to **`128`** and is configurable up to
**`65,535`** (`crates/server/src/config.rs`). On Linux with `SO_REUSEPORT`, each
edge opens its own socket, giving an aggregate pending-accept queue of
**`listen_backlog × E`** (for example, `512` on 4 edges at default `128`).
Raise `net.core.somaxconn` and `net.ipv4.tcp_max_syn_backlog` to at least
`listen_backlog` (and higher if an external proxy terminates TCP in front) so
the kernel does not clamp the backlog below what zero-rs requests. On Linux, server startup also validates `/proc/self/limits` (`Max open files`)
and fails closed if the soft descriptor limit is below `FD_required`
(`edges * (max_connections * fds_per_conn + listeners + 2)` plus `32` base
runtime descriptors, `8 * partitions`, and `2 + 4 * remote_peers` when
replication group links are active). Use `ServerConfig::tcp_keepalive` and
`ServerConfig::tcp_user_timeout` to detect dead silent peers without shortening
application-level ping intervals.

### Kernel TCP memory (`tcp_mem`, `tcp_rmem`, `tcp_wmem`)

Linux throttles or drops TCP allocations when total socket pages exceed
`net.ipv4.tcp_mem` (measured in 4 KiB pages: `low pressure high`). Keep minimum
per-socket buffers modest (`4096` bytes) when holding very large idle counts:

```text
net.ipv4.tcp_rmem = 4096 16384 16777216
net.ipv4.tcp_wmem = 4096 16384 16777216
```

Set `tcp_mem` high threshold safely below physical RAM minus `M_total` so TCP
buffer pressure triggers before the OOM killer.

### Server and engine configuration bounds

| Setting | Default | Rule for `N_total` connections |
| :--- | :--- | :--- |
| `ServerConfig::max_connections` | `100,000` **per edge** | Keep `E * max_connections >= N_total + headroom` (for probes and drains) |
| `EngineConfig::max_subscriptions` | `1,048,576` (`1 << 20`) | Raise above total live subscriptions across all keys |
| `EngineConfig::max_subscriptions_per_key` | `65,536` | Raise above maximum fan-out on any single key |
| `EngineConfig::max_pushes` | `65,536` | Raise above total pushes emitted in a single turn |
| `RuntimeConfig::edge_queue` | `65,536` (half reserved for replies) | Power of two; size above worst-case per-edge burst of in-flight replies + pushes |
| `RuntimeConfig::request_queue` | `16,384` | Power of two; size above concurrent pending commands per partition |

---

## Reconnect storm recovery time

When **1 node fails** in a `K`-node fleet holding `N_cluster` connections evenly
(`N_node = N_cluster / K`), each of the `K - 1` surviving nodes absorbs:

```text
N_absorb = N_cluster / (K * (K - 1))
```

Assuming connections land evenly across `E` edges and the storm does not starve
on listen backlog drops, the CPU-bound floor to accept and verify all absorbed
connections is:

```text
T_storm >= (N_absorb * t_storm) / (E * u_avail)
```

where `u_avail` is the spare fraction of each edge core available during the
storm (`u_avail = 1.0` for an otherwise idle server, or `1 - u_steady` while
serving normal traffic).

- **Multi-edge scaling is sub-linear on a shared host.** At 50,000 connections
  (`b3ad0f2`), moving from 1 edge to 4 edges raised per-connection server CPU
  from `78.0–80.6 µs` to `112.0–133.0 µs` (plain) and from `251.8–275.8 µs` to
  `304.2–360.8 µs` (TLS), cutting wall time from `3.52–3.59 s` to
  `1.61–2.05 s` (plain) and `10.87–13.15 s` to `4.49–5.42 s` (TLS). Always plug
  the multi-edge `t_storm` range into multi-edge estimates.
- **Backlog overflow past `128 × E`.** Simultaneous SYN bursts larger than
  `128 × E` trigger drops or refusals and wait on client retry timers or TCP
  SYN retransmits (`~1 s` initial RTO on Linux). Always configure clients with
  **exponential backoff and full jitter** (`zero-rs-client` uses `20 ms` to
  `1 s` exponential backoff with per-client full jitter `[0, pause]` and a
  `[0, 20 ms]` initial delay after `GOAWAY`; `zr-bench connections
  --storm-retries` exercises bounded retry backoff). Storm behavior past the
  `128` backlog has not yet been timed on the reference server.
- **TLS 1.3 resumption limits.** `TlsSettings::session_cache_size` defaults to
  `4,096` entries (`crates/transport/src/tls.rs`) and can be raised for larger
  fleets, though on ECDSA P-256 measured resumed handshakes (`188 µs` mean) were
  nearly identical to full handshakes (`194 µs` mean) because key exchange
  dominates. Furthermore, `zr_client` currently creates a fresh
  `rustls::ClientConfig` per connection and does not reuse sessions across
  reconnects, and losing a node invalidates any in-memory-only session cache on
  that node. Plan TLS storms using **full** handshake cost (`t_storm_tls`). If
  you deploy RSA-2048 certificates instead of ECDSA P-256, measure `t_hs_rsa`
  before sizing storm recovery.

---

## Worked examples

Totals are rounded to 1–2 decimal places; minor `0.01 GiB` sums reflect
rounding of individual lines.

### (a) 8 cores / 24 GiB RAM

Suggested layout: **`P = 2` partitions**, **`E = 4` edges**, **`2` cores** OS /
NIC / auxiliary.

**Fixed memory allocation (`2.0 GiB` app state, snapshots ON):**

| Component | Size | Status |
| :--- | ---: | :--- |
| OS & kernel overhead (`M_os`) | `2.00 GiB` | `estimated` |
| Base process RSS (`M_base`) | `0.10 GiB` | `measured` (`TUNING.md`) |
| App state (`S_app = 2.0 GiB × 2`, snapshots ON) | `4.00 GiB` | workload input (`f_snap = 2`) |
| Active buffer budget (`M_budget`) | `1.00 GiB` | `code default` |
| 20% RAM headroom (`0.20 × 24 GiB`) | `4.80 GiB` | policy |
| **Subtotal fixed** | **`11.90 GiB`** | |
| **Remaining for connections (user + kernel)** | **`12.10 GiB`** | |

**Connection tiers:**

| Tier | Status | User RSS | Kernel slab (`4.25 KiB`/sock) | Combined | Ping CPU @ `20 s` / `60 s` (`22 µs`) |
| :--- | :--- | ---: | ---: | ---: | :--- |
| 100,000 plain native | **measured rung** | `152.9 MiB` (`0.15 GiB`) | `415.0 MiB` (`0.41 GiB`) | `567.9 MiB` (`0.55 GiB`) | `0.11` / `0.04` cores |
| 100,000 TLS native (fresh) | **measured rung** | `969.2 MiB` (`0.95 GiB`) | `415.0 MiB` (`0.41 GiB`) | `1,384.3 MiB` (`1.35 GiB`) | `>= 0.11` / `>= 0.04` cores (`estimated` TLS framing) |
| 250,000 plain native (fresh) | *extrapolation* | `382.2 MiB` (`0.37 GiB`) | `1,037.6 MiB` (`1.01 GiB`) | `1,419.8 MiB` (`1.39 GiB`) | `0.28` / `0.09` cores |

- **Post-exchange note (100k rung):**
  - Pre-give-back plain TCP at `261,874 B/conn` would have needed **`24.39 GiB`**
    user RSS alone — exhausting this host. With 1 KiB give-back (`2,038 B/conn`
    measured at 10k after 65,536 B on `d7934849`), 100k plain fits in
    **`194.4 MiB` (`0.19 GiB`)** user RSS.
  - Pre-TLS-give-back TLS at `228,729 B/conn` would have needed **`21.30 GiB`**
    user RSS alone. With idle TLS buffer reclaim (`16,848 B/conn` measured at
    10k after 65,536 B on `d7934849`), 100k TLS fits in **`1,606.8 MiB`
    (`1.57 GiB`)** user RSS.
- **Arithmetic RAM ceiling (fresh, unmeasured extrapolation):** dividing
  `12.10 GiB` by `1,603 + 4,352 = 5,955 B` yields `~2,181,742` plain sockets;
  dividing by `10,163 + 4,352 = 14,515 B` yields `~895,093` TLS sockets. Raise
  `ServerConfig::max_connections` above `100,000` per edge (currently `400,000`
  total across 4 edges) before attempting above 400k, and do not rely on these
  ceilings without testing post-exchange steady state.
- **Reconnect storm (3-node cluster, 100k/node, 1 node lost):** each of the 2
  survivors absorbs `N_absorb = 50,000` connections onto `E = 4` edges:
  - Plain TCP (`112.0–133.0 µs/conn`, `u_avail = 1.0`): **`1.40–1.66 s`** CPU
    floor (matches measured 50k / 4-edge loopback wall time of `1.61–2.05 s`).
  - TLS 1.3 full ECDSA P-256 (`304.2–360.8 µs/conn`, `u_avail = 1.0`):
    **`3.80–4.51 s`** CPU floor (matches measured 50k / 4-edge loopback wall
    time of `4.49–5.42 s`).
  - Raise `ulimit -n` to at least `160,000` per server (for 150k surviving
    connections + overhead) and size the listen backlog / client retry jitter
    around `128 × 4 = 512` concurrent pending accepts.

### (b) 32 cores / 128 GiB RAM (mixed 1,000,000-connection target)

> *Unmeasured extrapolation: 1,000,000 concurrent connections is 10× the
> 100,000 maximum held in `BENCHMARKS.md`.*

Suggested layout: **`P = 8` partitions**, **`E = 18` edges**, **`6` cores** OS /
NIC / auxiliary. With default `max_connections = 100,000` per edge, capacity is
`1,800,000` sockets across 18 edges.

**Mixed 1,000,000-connection memory:**

| Protocol kind | Count | Per-conn RSS | Status | User RSS |
| :--- | ---: | ---: | :--- | ---: |
| Native plain TCP | `400,000` | `1,603 B` | `measured` (`b3ad0f2`) | `611.5 MiB` (`0.60 GiB`) |
| Native TLS 1.3 (fresh) | `200,000` | `10,163 B` | `measured` (`b3ad0f2`) | `1,938.4 MiB` (`1.89 GiB`) |
| HTTP/1.1 | `150,000` | `6,855 B` | `measured` (`d7934849`) | `980.6 MiB` (`0.96 GiB`) |
| WebSocket | `100,000` | `7,422 B` | `measured` (`6c7ab3cd`) | `707.8 MiB` (`0.69 GiB`) |
| MQTT | `50,000` | `1,911 B` | `measured` (`6c7ab3cd`) | `91.1 MiB` (`0.09 GiB`) |
| Native `sub` (1 subscription) | `100,000` | `3,508 B` | `measured` (`6c7ab3cd`) | `334.5 MiB` (`0.33 GiB`) |
| **User RSS subtotal** | **`1,000,000`** | | | **`4.55 GiB`** |
| **Kernel slab subtotal** | **`1,000,000`** | `4,352 B` | `estimated` (from pair) | **`4.05 GiB`** |
| **Combined connection RAM** | | | | **`8.61 GiB`** |

Adding fixed node allocations (`M_os = 4.0 GiB`, `M_base = 0.2 GiB`,
`S_app = 16.0 GiB`, `M_budget = 4.0 GiB`):

- **Snapshots ON (`f_snap = 2`, `32.0 GiB` state):** **`48.81 GiB`** used,
  **`79.19 GiB`** headroom (61.9% free).
- **Snapshots OFF (`f_snap = 1`, `16.0 GiB` state):** **`32.81 GiB`** used,
  **`95.19 GiB`** headroom (74.4% free).
- **TLS post-exchange margin:** At the measured `d7934849` post-65 KiB reclaim
  figure (`16,848 B/conn`), those 200,000 TLS sockets consume **`3.14 GiB`**
  user RSS (`+1.25 GiB` above fresh, snapshots-ON usage **`50.06 GiB`**). By
  contrast, without TLS idle reclaim (`228,729 B` pre-give-back), those 200k
  sockets would have consumed **`42.60 GiB`** (`+40.71 GiB` above fresh,
  pushing snapshots-ON usage to **`89.52 GiB`**, `38.48 GiB` headroom).

**Edge CPU budget (`E = 18` cores):**

| Load component | Calculation | Cores | Status |
| :--- | :--- | ---: | :--- |
| Keep-alive pings | `(700k / 20 s + 100k / 15 s + 50k / 60 s) = 42,500/s × 22 µs` | `0.94` | `measured` plain base / `estimated` for TLS, WS, MQTT |
| Steady accepts | `5,000/s × 125 µs` plain + `1,000/s × 330 µs` TLS | `0.96` | `measured` (`b3ad0f2` midpoints) |
| Active requests | `200,000 req/s × 20.10 µs` (measured `schedstat` unbatched depth-1 native edge CPU) | `4.02` | `measured` (`D901`) |
| Fan-out delivery | `1,000 pub/s × 50 subs = 50,000 push/s × 15 µs` | `0.75` | `estimated` |
| Silent edge baseline | `18 × 0.02` cores | `0.36` | `measured` (`b3ad0f2`) |
| **Total edge CPU** | | **`7.03`** | **`39.1%` of 18 edges** (`<= 65%` target) |

**Host limits:** `LimitNOFILE >= 1,002,048` (set `1,200,000` with failover
margin), aggregate listen backlog `128 × 18 = 2,304`, and `EngineConfig`
defaults (`max_subscriptions = 1,048,576`) cover 100,000 single-subscription
connections unless more than `65,536` share one key (raise
`max_subscriptions_per_key` and `max_pushes` if so).

### (c) 10,000,000 concurrent connections

> *Unmeasured extrapolation: 10,000,000 concurrent connections is **100×** the
> 100,000 maximum held in `BENCHMARKS.md`. zero-rs does not claim 10,000,000
> connections until measured on dedicated hardware.*

**Aggregate connection memory across 10,000,000 connections:**

| Memory component | Plain TCP native | TLS 1.3 native | Status |
| :--- | ---: | ---: | :--- |
| Fresh user RSS | `14.93 GiB` (`1,603 B`) | `94.65 GiB` (`10,163 B`) | `measured` unit (`b3ad0f2`), extrapolated count |
| Post-exchange user RSS (65 KiB, 10 s idle) | `18.98 GiB` (`2,038 B` w/ 1 KiB give-back) | `156.91 GiB` (`16,848 B` w/ TLS reclaim; `2.08 TiB` pre-give-back) | `measured` unit (`d7934849`), extrapolated count |
| Kernel slab (`4.25 KiB`/sock) | `40.53 GiB` | `40.53 GiB` | `estimated` from loopback pair |
| **Fresh user + kernel** | **`55.46 GiB`** | **`135.18 GiB`** | |

**Aggregate keep-alive ping CPU (`22 µs` plain base):**

| Ping interval (`I`) | Aggregate pings/s | Plain ping cores | Note |
| :--- | ---: | ---: | :--- |
| `20 s` (`idle_timeout = 60 s`) | `500,000/s` | **`11.00`** | Default `zr_client` interval |
| `60 s` (`idle_timeout = 180 s`) | `166,667/s` | **`3.67`** | Recommended floor for large idle fleets |
| `180 s` (`idle_timeout = 540 s`) | `55,556/s` | **`1.22`** | Check NAT/firewall idle-timeout compatibility |

**Recommended topology — 11-node (`10 + 1`) fleet of 32 cores / 128 GiB nodes:**

- Steady state: **`~909,091` connections/node** (`1.36 GiB` plain / `8.60 GiB`
  TLS fresh user RSS + `3.68 GiB` kernel slab per node).
- After losing **1 node**, each of the `10` survivors climbs to `1,000,000`
  connections (`N_absorb = 90,909` onto `E = 18` edges):
  - Plain TCP (`112.0–133.0 µs/conn`, 4-edge measured range, `u_avail = 1.0`):
    **`0.57–0.67 s`** CPU floor per survivor.
  - TLS 1.3 full ECDSA P-256 (`304.2–360.8 µs/conn`, 4-edge measured range,
    `u_avail = 1.0`): **`1.54–1.82 s`** CPU floor per survivor.
- **Full fleet cold rebuild** (all 10,000,000 onto `10 × 18 = 180` surviving
  edges, `u_avail = 1.0`): **`7.39 s`** plain (`133.0 µs`), **`20.04 s`** TLS
  (`360.8 µs`).
- **Hypothetical single-node cold rebuild** (10,000,000 onto `E = 64` edges,
  ignoring backlog drops and NIC limits): **`20.78 s`** plain (`133.0 µs`),
  **`56.38 s`** TLS (`360.8 µs`).
- **Ephemeral ports to test 10,000,000 against one `(dst_ip, dst_port)`:**
  - At Linux default `28,232` ports/IP: **`355`** source IP addresses.
  - At widened `60,000` usable ports/IP: **`167`** source IP addresses (or split
    across `dst_ports` listener ports and multiple dedicated generator hosts).
  - Bypass or raise `nf_conntrack_max` above `10,000,000` on every host and
    middlebox along the path.

---

## Disk-backed state store (`DiskStore`) and views (`DiskViewStore`)

When application state or secondary views exceed RAM, add the `DiskStore` and
`DiskViewStore` memory and storage budgets to `M_total` above. All `DiskStore`
and `DiskViewStore` throughput and amplification figures below are **derived**
from the storage format and merge rules or **estimated** from design assumptions
in [STATE_STORE.md](STATE_STORE.md) — **none has been measured yet on dedicated
datacenter NVMe hardware** (see [TODO.md](../TODO.md)).

### Memory overhead (`DiskStore` and `DiskViewStore`)

| Component | Sizing formula / default | Status | Notes |
| :--- | :--- | :--- | :--- |
| Resident Bloom filters & index blocks | `~0.59–0.66%` of on-disk state for filters (`~0.93–1.0%` with index blocks, assuming `240 B` entries) | `estimated` | Keeps cold point lookups to one device read; without resident filters/index, lazy levelling can issue `10–19` reads at `100 GiB`. |
| Two-share block cache (`BlockCache`) | `DiskViewStore` default `256 MiB` (`cache_meta_share = 75%` for filters/index, `25%` data); size `DiskStore` cache for working set + `>= 1%` of total disk state | `code default` / `estimated` | Unused metadata share borrows cleanly into data blocks until metadata fills. |
| Active & frozen memory tables | `64 MiB` per flush table (bounded by `frozen_max`, plus engine hot table) | `derived` | Reserve `2–4 × 64 MiB` per actively written partition for burst absorption while flushes write and read back. |
| Cross-thread reader pinning (`ViewPool`) | Bounded explicitly by birth-stamp version budget | `derived` | Long-lived snapshots/scans pin superseded versions until dropped; cap scan duration or budget extra RAM for concurrent readers. |

**`DiskViewStore` cache sharing (`StateBack` vs legacy `open_runs`, D814, #330).**
Views opened via `DiskViewStore::open_state_with_resources` (`StateBack` over
`zero-rs-state` sorted runs with 15+1 XOR parity) or `Builder::state_view`
share **one node-wide** `zr_state::cache::BlockCache`, merge `Pacer`, and
`DeviceCounters` through `StateViewResources` (`Runtime::state_view_resources`),
sharing `disk_state`'s `BlockCache` when `view_cache_bytes` is unset and
enforcing `max_state_memory_bytes` at startup (`DiskViewStore::open_state`
constructs a standalone `StateViewResources` sized from
`DiskViewConfig::cache_bytes` when none is passed). Legacy views opened via
`DiskViewStore::open_runs` still run `zero-rs-store`'s standalone `RunBack` and
keep per-view caches, memory tables, and merges that add up across `V × P`.

### Disk space and I/O overhead (`DiskStore`)

Under lazy levelling (`T = 6`, `64 MiB` last-level pieces, 15+1 XOR parity =
`+6.7%` bytes, and direct read-back verification before committing flushes or
merges; [STATE_STORE.md](STATE_STORE.md) §1.2):

- **Peak disk space:** **`1.17–1.28×`** live logical state size per replica
  (`estimated`, including 15+1 parity and active merge working files) plus WAL
  segments retained between checkpoints (`snapshot_every`, default `100,000`
  records) and any pinned `SweepHold` during streaming checkpoint catch-up
  transfers (now enabled in replication groups, D815 / #173; startup validates
  `check_disk_log_room(group.max_batches, snapshot_every, dc.l0_max, 1)`, and
  a transfer pin and its sweep hold lapse after `transfer_hold` idle or
  `transfer_pin_max`). Add
  at least `25%` free filesystem headroom on top of peak disk space.
- **Sustained write amplification (`100 GiB` full store, uniform overwrite):**
  - Logical write amplification `W = 11` (`derived`: `1` WAL + `1` flush + `9`
    merges across tiered levels and levelled last level).
  - Total device traffic **`~32.3` device bytes per changed byte** (`estimated`:
    `1` log + `10.67` parity-expanded writes + `10` merge reads + `10.67`
    read-back verification).
- **Device isolation:** paced merges, direct read-backs, checkpoints, and
  background scrubs compete with WAL `fdatasync` if they share one block device.
  Place WAL directories on a dedicated NVMe device (or measure tail-latency
  isolation under full merge load before co-locating).

---

## Continuous partition archive (`PartitionArchive`)

Every replica in a group writes its own hash-chained immutable archive
(`zero-rs-archive`) independently off the partition thread ([ARCHIVE.md](ARCHIVE.md)).
Archive figures below are **derived** from the binary format or **estimated**
from ingest assumptions and are **pending final hardware measurement**.

| Parameter / quantity | Formula / threshold | Status | Notes |
| :--- | :--- | :--- | :--- |
| Segment framing overhead | `132 B` per segment (`64 B` header + `68 B` trailer) + `20 B` per record | `derived` | Omits per-log WAL batch secrets so every replica writes byte-identical segments and SHA-256 chain heads. |
| Two-tier paged manifest (`manifest.zrm` + `mpage-*.zrm`) | Active `manifest.zrm` `<= 7,424 B` (`<= 64` tail segments + `48 B`/gap); sealed `mpage-*.zrm` `<= 115,896 B` per `1,024` segments (`~5.6 KiB`/close amortized; `~100 KiB` RAM index per `1,000,000` segments) | `derived` | `O(1)` per-close metadata I/O across `> 1,000,000` segments (`D650`; reproducible via `zr-bench archive-manifest`). |
| Periodic 7-day scrub scope (`ArchiveFollowerConfig::scrub_remote`) | `false` (`local-only` + `mpage-*.zrm` chain) | `code default` | Bounds periodic scrub I/O to `archive_local_max` with zero remote object egress; set `with_scrub_remote(true)` or trigger `ScrubNow` to re-read remote-only objects. |
| Local quota thresholds (`archive_local_max`) | `>= 80%` → `ArchiveHealth::Degraded`; `>= 95%` → primary refuses writes with `Overloaded` (`archive`) | `code default` | WAL release pins at `log_floor` (newest closed archive segment); keep `archive_local_max` sized for `>= 24–48 h` of second-copy outage headroom. |
| Local eviction prerequisite | Full `SecondCopy` upload + full read-back SHA-256 match + durable manifest update (`local = false`) | `derived` | Local disk cannot reclaim segments while the second copy is unreachable or failing verification. |

**Illustrative daily volume and second-copy egress (`estimated`, from [ARCHIVE.md](ARCHIVE.md) §1.2):**

| Workload assumption | Sustained ingest | Daily volume | Time to `95%` of `4 TB` local cap (no second copy) | Second-copy egress (per member) |
| :--- | ---: | ---: | ---: | ---: |
| `100,000 cmd/s × 200 B` | `20 MB/s` (`derived`) | `~1.7 TB/day` | `~53 hours` | `~160 Mbit/s` |
| `800,000 rec/s × 180 B` (node total) | `144 MB/s` (`derived`) | `~12.4 TB/day` | `~7.3 hours` | `~1.15 Gbit/s` |

Deployments at sustained write rates require a configured `SecondCopy` backend
with network egress headroom above peak ingest plus catch-up burst margin.

---

## Multi-partition fleet placement

For a fleet of `n` nodes hosting `P` partitions with replication factor `R`
(`R <= n`; see [PLACEMENT.md](PLACEMENT.md)):

| Quantity | Formula / bound | Status | Notes |
| :--- | :--- | :--- | :--- |
| Replicas held per node (ring placement) | `floor(P * R / n)` to `ceil(P * R / n)` | `derived` | Partition count `P` and 16-byte routing seed are fixed at `zr-ctl format`. |
| Initial primaries per node (ring placement) | `floor(P / n)` to `ceil(P / n)` | `derived` | Rebalanced deterministically via `preferred_leaders`. |
| Peer links per node | `2 * (R - 1)` under ring placement; up to `(R - 1) * held_replicas` after rebalancing | `derived` | Bounded by `max_peers`; per-peer outbound TCP queue memory is bounded by `LinkConfig::protocol_max_bytes` (`64 MiB` default) + `8 MiB` control + `32 MiB` bulk (`104 MiB` default per peer, `2×` on active Linux RDMA sessions holding queued and pending buffers). |
| Placement table RAM per node | `~P` entries in `PlacementGossip` (`zr_core::placement::Table`) plus encoded `NotLeader` TLV refusal data (`~1 MiB` at `P = 4,096`), plus one node entry for each node kept, at most `GossipConfig::max_nodes` (default 4,096) of at most 7,168 bytes each (a few tens of bytes each in practice; `~57 MiB` at the limit with every entry at its largest, counting the decoded list of unheard peers) | `derived` | Zero placement lookup and zero lock on held-partition requests. A node entry is kept only for the node itself, its link peers and the members that partition entries name. |
| Placement gossip bandwidth | Change-triggered pushes coalesced over `10 ms` + periodic digests (`~16 × n` bytes/s when node entries differ; `~16 KiB/s` at `n = 1,000`) | `derived` | Negligible steady-state bandwidth even at large `n`. |
| Bulk move pacing (`move_rate`, `--max-moves`) | Default `zr-ctl rebalance --max-moves 2`; learner request back-off caps sender re-reads | `code default` | Multi-host move goodput and tail-latency impact under load are **pending dedicated hardware measurement** ([TODO.md](../TODO.md)). |

---

## Replacing estimates with measurements

Run the release binary of `zr-bench connections` (two processes, ideally on
separate machines over the real network) to replace every `estimated` row with
your host's numbers:

```sh
# 1. Server (repeat --kind for native, http1, ws, mqtt, sub;
#    add --cert <file> to both server and holder for TLS, except mqtt).
#    Pass 5 addresses for 100,000 connections (the holder caps at 20,000 per address).
#    Use --idle-timeout 3600 for commands #2, #3, and #5; restart with
#    --idle-timeout 60 specifically for command #4 (--idle-sweep 70).
zr-bench connections \
  --listen <host>:<p1>,<host>:<p2>,<host>:<p3>,<host>:<p4>,<host>:<p5> \
  --kind <kind> --edges 4 --max-connections 35000 --idle-timeout 3600

# 2. Holder: fresh RSS, post-exchange RSS, 60 s idle hold, busy probe, connect rate
#    Pass --server-pid <pid> when server and holder run on the same host.
zr-bench connections \
  --to <host>:<p1>,<host>:<p2>,<host>:<p3>,<host>:<p4>,<host>:<p5> \
  --kind <kind> --count 100000 --threads 4 --exchange 65536 --hold 60 \
  --busy 4 --busy-seconds 10 --probe-interval 2

# 3. Subscriber fan-out delivery latency and server CPU per push
zr-bench connections \
  --to <host>:<p1>,<host>:<p2>,<host>:<p3>,<host>:<p4>,<host>:<p5> \
  --kind sub --count 100000 --sub-keys 1 --delivery 10 --busy 1 --busy-seconds 5

# 4. Idle sweep cost to 4 active connections (restart server with --idle-timeout 60)
zr-bench connections \
  --to <host>:<p1>,<host>:<p2>,<host>:<p3>,<host>:<p4>,<host>:<p5> \
  --kind native --count 100000 --idle-sweep 70 --busy 4

# 5. Reconnect storm past the 128 listen backlog (3 addresses for 50,000 connections)
zr-bench connections \
  --to <host>:<p1>,<host>:<p2>,<host>:<p3> \
  --kind native --count 50000 --threads 4 --storm 256 --storm-retries 20
```

For a repeatable single-command rung (default `100,000` plain TCP with the
default `1 GiB` budget and continuous active probe):

```sh
scripts/connections.sh 100000 plain
scripts/connections.sh 100000 tls
```

`scripts/connections.sh` refuses counts above `100,000` unless you pass
`--unshared-host <machine-name>` so shared build hosts cannot be pushed past
their memory or socket limits:

```sh
scripts/connections.sh 1000000 plain --unshared-host <machine-name>
scripts/connections.sh 10000000 plain --unshared-host <machine-name>
```

Record the commit hash, machine specification, kernel sysctls, and multi-round
min/median/max ranges alongside every updated figure. See
[OPERATIONS.md](OPERATIONS.md) and [PROTOCOLS.md](PROTOCOLS.md) for runtime
configuration and protocol details.
