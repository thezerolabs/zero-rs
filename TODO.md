# To do

Work that is known and not done, with what each item needs. An item leaves
this file when it is done and its result is in the documentation.

## Measure on real hardware

Nothing has been measured yet on separate servers or on datacenter drives.
The figures in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) come from single
machines, with every process on the one machine and the network over
loopback, and each says which machine it was.

The items below need machines the project does not have yet: separate
servers with datacenter NVMe drives that have power-loss protection, and
25 GbE between them. None of them holds up a release. Each replaces an
estimate with a figure when it is done. Those that need real hardware
(datacenter NVMe drives, RDMA network cards, separate servers) stay held
by the owner until the owner runs them on such machines.

Timed runs on the shared Linux build server are suspended. The speed
figures of `0.4.x` are to be measured on the owner's reference hardware
(item 1, tracked in #102, #103, #161, and #400) and recorded through the
timing ledger with committed raw outputs, not on the build server.

1. **A reference machine, and the baseline on it** (#10, #102, #103, #161, #400). Run the published
   benchmark rows on one named machine that stays the same from release to
   release, commit the raw output files beside `docs/BENCHMARKS.md`, and
   publish them beside the present ones with the machine's description.
2. **Durable writes on a drive with power-loss protection** (#102, #105). Report what
   the drive says of its volatile write cache, measure the time of one
   durable write of 4 KiB, and take the durable rows of the benchmarks
   again.
3. **A replica group on separate machines** (#102, #105). With the nodes of a group on
   separate servers: the round trip of an empty message over a peer link, as
   the floor of the network; a durable replicated write, as commands a
   second and as p50 and p99 with 1, 256 and 16,384 commands on their way
   (closed-loop runs pause new sends during a stall, so their percentiles
   exclude commands a stall would have delayed), plus open-loop
   `zr-bench drive --rate <R>` runs at roughly 25%, 50%, and 75% of
   closed-loop durable capacity reporting `p50`, `p99`, and `p99.9` from
   scheduled due time alongside refused and unanswered counts; the time of a
   failover; and where a replicated write spends its time, step by step. The
   commands for a group on three machines are written out in the section
   "A group on separate machines" of `docs/BENCHMARKS.md`.

   The cases are one script, `scripts/machines.sh`, run on every machine
   with the same list of addresses and its own role; it uses no ssh and
   opens no port. It also runs, on server 0 alone, the single-node cases
   that items 1 and 2 need. Build each commit to compare in release from
   the repository (as the baseline `702d58e` or later, then the tips after
   the work on grouped writes and on the counters of the replicas) and copy
   each binary to every machine. A build with no `node` command, `v0.2.0`
   among them, has every case printed as skipped; one whose output has
   lines the script does not know prints failed; use the script of the
   newest commit. The script cannot detect a difference between the
   machines' clocks, which must agree to within 1 s (the margin is the 3 s
   of `--gap`; `--lead` does not widen it): check `chronyc tracking`, or
   read `date -u +%s` on all machines at once, and compare the checksum of
   the settings in each plan line. Choose a start a few minutes ahead and
   give it as the same `--start-at HH:MM` (UTC) on every machine. On each
   server N of three:

   ```text
   scripts/machines.sh --role server --id N --servers A,B,C --client X --dir DIR --build base=PATH --build new=PATH --rounds 8 --start-at HH:MM
   ```

   and on the client machine:

   ```text
   scripts/machines.sh --role client --servers A,B,C --client X --build base=PATH --build new=PATH --rounds 8 --start-at HH:MM
   ```

   The full run of 8 rounds of 2 builds is 416 slots of 28 s, about
   3 h 14 min, and a hang-up ends a machine's role: run it under `nohup` or
   `tmux`. Each machine writes
   `machines-out/<round>-<build>-<case>-<role><id>.txt` (the client's has
   no id) and prints one verdict line per case. What no single machine can
   see: with no client running, every server prints ok for the native
   cases, so the `done` line of each machine must account for every slot
   and the four are compared; a group case in one process ran only if one
   server prints a plain `ok` and the others print `ok (not the primary of
   every partition...)`. Read every `warn` and `failed` line before any
   figure, and report with the machine description (CPU, kernel, drive
   model and firmware, file system and mount options, network card, the
   settings of `docs/TUNING.md`). What it does not measure and prints as
   skipped: the durable write of 4 KiB timed by the benchmark's own loop,
   failover across machines, and the breakdown of one durable replicated
   command.
4. **Held connections at scale** (#159). 1,000,000 and then 10,000,000 connections
   held by one node. The server's processor time for a ping, for taking a
   connection and for a TLS handshake through a network card, in place of
   loopback. Then the sizing figures that are estimates today are replaced
   by measured ones. Connection scale above 100,000 is run on the owner's
   machines only.
5. **RDMA peer links on RDMA network cards** (#160). RDMA peer links (dynamic
   `libibverbs` loading, traffic-class framing, TLS 1.3 sealing, and automatic
   TCP fallback) are built and tested against the stand-in and fuzzer. What
   remains is running them over real RDMA hardware (InfiniBand, or RoCE on a
   lossless network) and reporting a replicated write over RDMA beside the TCP
   figures of item 3 on the same machines.

   On each card, and on the software device rxe on the same machines, the
   run also checks what the release of a closed link's room in its
   completion queue rests on: once the destroy of a queue pair has
   returned, no completion of that pair is written to the queue. The test
   `a_destroyed_pairs_queued_completions_hold_off_a_new_pair_on_the_device`
   in `crates/io/tests/rdma_device.rs` checks it, run with
   `ZR_RDMA_DEVICE=required`.
6. **The latency profile and the reply without a system call, on processors
   set aside** (#19, #161). On a machine with processors set aside for the partitions
   and the edges, as "The host" in `docs/TUNING.md` describes: the rows
   `open` at 100,000 commands a second in memory, and `closed` with one
   caller in memory and with durable writes, against a build without either
   change, in at least 8 interleaved rounds, at p50, p99, p99.9 and p99.99.
   Each change is kept only if every compared run has zero refused or
   unanswered commands (`report.comparable()`) and improves p99 and p99.9
   beyond the range between rounds, and is taken out if it does not.
7. **Disk-backed state store, `DiskViewStore`, continuous archive, and NVMe
   pass-through on datacenter NVMe drives** (#160, #161, #517, #519, #520). Measure the sustained write,
   point-read, range-scan, flush/merge tail-latency, archive ingest/scrub, and
   `zr-bench store-write` / `rdma-pingpong` figures on real NVMe drives and
   replace the derived/estimated rows in `docs/STATE_STORE.md`,
   `docs/ARCHIVE.md`, and `docs/SIZING.md` with measured numbers.
8. **Multi-partition fleet moves under load on separate servers** (#161). Measure live
   `zr-ctl move` and `zr-ctl rebalance` goodput, learner catch-up duration,
   sender disk reads, and foreground p99 latency under default and tuned
   `move_rate` across separate hosts.

### Unmet roadmap latency and hardware criteria

`D491`–`D494` are reclassified by `D888` as met in part; the latency and
hardware parts below remain open until measured on dedicated hardware:

1. **`RM-02` depth-1 Linux network latency (`D491`, #161).** Load:
   `zr-bench network --edges 4 --clients 16` (depth 1, unbatched, memory log).
   Target: latency improvement on Linux relative to `0.2.0` (held on macOS,
   not yet met on the shared Linux VM). Machine: dedicated Linux reference
   host.
2. **`RM-02` network tail latency above 1,000,000 cmd/s (`D492`, #161).**
   Load: `zr-bench network --edges 4 --clients 16` at a stated offered rate
   or queue depth (`<= 32` per client or open-loop `--rate`) on the memory
   log. Target: `> 1,000,000 cmd/s` with `0` failed/refused and `p99 < 500 µs`.
   Machine: dedicated multi-core Linux reference host.
3. **`RM-05` 3-node durable throughput and latency (`D493`, #102, #105).**
   Load: `zr-bench cluster --partitions 4 --dir DIR --sync full` at moderate
   concurrency (recording `p50` and `p99`; on the shared VM `500,000 cmd/s`
   was only reached at `8 × 512 = 4,096` in flight with `p99` `25.7–28.8 ms`).
   Target: `> 500,000 committed cmd/s` at a stated moderate load and bounded
   `p99`. Machine: three dedicated servers with datacenter NVMe drives with
   power-loss protection.
4. **`RM-06` Linux NVMe stability and tail latency (`D494`, #102, #105).**
   Load: `zr-bench closed --dir DIR --sync full` across interleaved rounds
   (`4 × 64` spread and `1 × 1` `p99`). Target: run-to-run spread `< 20%` and
   `1 × 1` `p99` down `>= 25%` vs `0.2.0`. Machine: dedicated Linux host with
   datacenter NVMe drive with power-loss protection.

## Deferred work

Items intentionally deferred past `0.4.x`:

1. **Failure-domain-aware placement (zones and racks)** (#534). Extend `zr-ctl format`
   and `zr-ctl rebalance` (`zr_core::placement`) with rack/zone spread
   constraints so replicas of a partition are placed across distinct failure
   domains (noted in `docs/PLACEMENT.md`).
2. **Post-give-back and protocol-mix connection measurements** (#159). Re-measure
   post-exchange idle RSS (plain TCP with 1 KiB give-back / `buffer_pool` and
   TLS 1.3 with idle buffer reclaim) plus HTTP/1.1, WebSocket, MQTT, `sub`
   fan-out delivery, idle sweep, and post-backlog reconnect storms to replace
   the remaining `estimated` rows in `docs/SIZING.md`.
3. **Pre-1.0.0 public API stabilization** (#535). Migrate remaining `frozen` stats and
   config structs that still have external struct-literal or exhaustive-match
   callers (and apply `#[non_exhaustive]` to remaining stats/config structs
   such as `GroupConfig`, `ClusterConfig`, `ClusterReport`, `DriverStats`,
   `NetStats`, `OracleStats`, and `WorldStats`, updating `docs/API.md` together).
