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
6. **The latency profile and the reply without a system call, on processors
   set aside.** On a machine with processors set aside for the partitions
   and the edges, as "The host" in `docs/TUNING.md` describes: the rows
   `open` at 100,000 commands a second in memory, and `closed` with one
   caller in memory and with durable writes, against a build without either
   change, in at least 8 interleaved rounds, at p50, p99, p99.9 and p99.99.
   Each change is kept only if it improves p99 and p99.9 beyond the range
   between rounds, and is taken out if it does not.
