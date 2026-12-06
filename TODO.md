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
estimate with a figure when it is done.

1. **A reference machine, and the baseline on it.** Run the published
   benchmark rows on one named machine that stays the same from release to
   release, and publish them beside the present ones with the machine's
   description.
2. **Durable writes on a drive with power-loss protection.** Report what
   the drive says of its volatile write cache, measure the time of one
   durable write of 4 KiB, and take the durable rows of the benchmarks
   again.
3. **A replica group on separate machines.** With the nodes of a group on
   separate servers: the round trip of an empty message over a peer link, as
   the floor of the network; a durable replicated write, as commands a
   second and as p50 and p99 with 1, 256 and 16,384 commands on their way;
   the time of a failover; and where a replicated write spends its time,
   step by step. The commands for a group on three machines are written
   out in the section "A group on separate machines" of
   `docs/BENCHMARKS.md`.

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
4. **Held connections at scale.** 1,000,000 and then 10,000,000 connections
   held by one node. The server's processor time for a ping, for taking a
   connection and for a TLS handshake through a network card, in place of
   loopback. Then the sizing figures that are estimates today are replaced
   by measured ones.
5. **RDMA peer links on RDMA network cards.** The links between the
   replicas of a group are to use RDMA where a node finds it, and TCP
   everywhere else. Building that needs no hardware. What needs it is their
   run over cards that support RDMA (InfiniBand, or RoCE on a lossless
   network), and a replicated write over them reported beside the TCP
   figures of item 3 on the same machines.

   On each card, and on the software device rxe on the same machines, the
   run also checks what the release of a closed link's room in its
   completion queue rests on: once the destroy of a queue pair has
   returned, no completion of that pair is written to the queue. The test
   `a_destroyed_pairs_queued_completions_hold_off_a_new_pair_on_the_device`
   in `crates/io/tests/rdma_device.rs` checks it, run with
   `ZR_RDMA_DEVICE=required`.
6. **The latency profile and the reply without a system call, on processors
   set aside.** On a machine with processors set aside for the partitions
   and the edges, as "The host" in `docs/TUNING.md` describes: the rows
   `open` at 100,000 commands a second in memory, and `closed` with one
   caller in memory and with durable writes, against a build without either
   change, in at least 8 interleaved rounds, at p50, p99, p99.9 and p99.99.
   Each change is kept only if it improves p99 and p99.9 beyond the range
   between rounds, and is taken out if it does not.
