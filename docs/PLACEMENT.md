# Partition placement across a fleet

This document records the design for placing a cluster's partitions across a
fleet of nodes, exchanging placement hints over peer links, refusing requests
at non-holders, moving partitions between nodes, spreading leaders, and routing
clients. Decisions named `Dn` refer to [DECISIONS.md](DECISIONS.md).

The pure placement core (`Table`, `Entry`, `NodeEntry`, `Digest`, `Entries`,
`ring`, `preferred_leaders`, `plan`, `MoveStep`, `Routes`, and `fnv1a64`) is
implemented in `crates/core/src/placement/` (`zero-rs-core`), shared by the
runtime, simulator, and client without I/O, clocks, or threads. Learner request
timeout back-off (`TRANSFER_TRIES`, `BACK_OFF_CAP`) is implemented in
`crates/cluster/src/replica.rs`. Runtime placement wiring, wire extensions,
client route tables, and `zr-ctl` fleet commands follow the design recorded
here.

**Terms.** A *fleet* is the set of nodes formatted under one `cluster_id`. A
*holder* of partition `p` runs a replica of `p` as a member or a learner. A
*record* is a partition's member list for one epoch, committed in that
partition's own log. The *table* is a node's hint of every partition's record
and last-heard leader. The *fleet block* is a small two-copy binary file at the
root of a node's data directory written offline at format. `P` is
the partition count, `R` is the member count of one partition, and `n` is the
number of nodes in the fleet.

## Summary of decisions

| Question | Decision |
|---|---|
| Naming a node, replica, and fleet ([Section 1](#1-naming-nodes-replicas-and-fleets)) | Node by `u16` (`0..=65_534`), replica by `(partition, node, stint)`, fleet by `cluster_id` (also sent in server hello). `P` and routing seed are fixed at format. |
| Where membership lives and startup ([Section 2](#2-membership-and-startup-superblocks-and-the-fleet-block)) | In each partition's own log and superblock pair. A node runs only the partitions its superblocks mark as member or learner. A binary, checksummed fleet block holds `cluster_id`, node number, `P`, routing seed, and formation lists; `fleet.hints` caches the table across restarts. Nothing editable by an operator decides what a node holds. |
| Peer links ([Section 3](#3-links-and-placement-table-exchange)) | One shared link between each pair of nodes that share at least one partition, plus one feeder link for an empty node. Placement entries ride as version-2 peer partition messages (tags `20`, `21`, and `22` in the control traffic class), pushed on change and repaired by bounded digests. |
| Non-holder responses ([Section 4](#4-non-holder-responses-table-ranking-and-correction)) | Only `NotLeader` (code 13), extended with a length-prefixed TLV field block carrying leader address, partition, epoch, view, members, own-record marker, and correction count. Built once per entry change; zero lookup and zero lock on the held-partition request path. |
| Wire protocol compatibility ([Section 5](#5-wire-protocol-notleader-and-server-hello)) | Three per-connection forms of code 13: code 2 `Stopped` without opt-in, hint-only code 13 for `PING zr1 reads 13` / WebSocket `zr.v2`, and TLV field block for `CAP_NOT_LEADER`. Server hello adds `cluster_id` once formatted. |
| First placement ([Section 6](#6-first-placement-at-format)) | Offline `zr-ctl format` (`--partition <p>` for one group, or `--partitions <P> [--replicas <R>]` for ring placement). The ring spreads replicas and first-view primaries within one of even and keeps the sharing graph connected. |
| Views, sinks, and subscriptions ([Section 7](#7-views-sinks-and-subscriptions)) | Per-partition, living only where the partition is held. One optional slot (`RwLock<Option<SharedView>>`) per `(view, partition)` with deferred name resolution, filled on live `join`/`new_group` and emptied on retirement (`View::held`, `StoreError::NotHeld`). Sinks and table standby loaders likewise attach and detach per slot, and refused `join`/`new_group` calls validate before writing `superblock` or `learner.move`. Moves build target views and seed sinks while the target is still a learner. Subscriptions end with `NotLeader` and resume with `after`. |
| Moving, spreading, rebalancing ([Section 8](#8-moving-partitions-leader-spread-and-rebalancing)) | Seven idempotent steps (`1..=7`, after pre-flight validation) driven by `MoveStep`, using one `replace` reconfiguration (never a four-member group). Data deleted only by `forget`, leaving a retired superblock tombstone. One deterministic `preferred_leaders` function drives leader spread and rebalance. |
| Changes in `crates/cluster` ([Section 9](#9-scope-of-changes-in-cratescluster)) | One small addition beyond per-partition reconfiguration: exponential timeout back-off for learners under `move_rate` metering (member timing unchanged). |
| Client routing ([Section 10](#10-client-routing-and-hop-bounds)) | Per-partition `Routes` cache pinned to `cluster_id`, `MAX_HOPS = 3`. At most 1 hop on first call and 2 hops after a move once the queried node's table has settled. |

## 1. Naming nodes, replicas, and fleets

- **Node (`NodeId`).** A `u16` number from `0` to `65_534`, assigned by the
  operator and unique within the fleet (`65_535` is reserved and never names a
  node). It identifies the node in link handshakes, TLS certificate names
  (`n<number>.<suffix>`), and membership records.
- **Replica.** Identified by `(partition, node, stint)`. The `stint` is a
  random `u64` drawn when a node joins a partition as a learner, or `0` for a
  formation member. It distinguishes a returning disk from a new replica that
  reuses the same node number.
- **Fleet.** Identified by `cluster_id: u64`, drawn at format. Every link
  message carries it, and nodes drop messages carrying any other `cluster_id`.
  The server hello carries it once the node is formatted so clients pin their
  fleet and never follow a stale address to a different fleet.
- **Fixed topology parameters.** The partition count `P` (up to
  `MAX_PARTITIONS = 1 << 31`) and the routing seed are fixed at format and
  identical on every node: a key's partition never changes. A new empty node
  starts with the same `cluster_id`, partition count, and routing seed via
  `GroupConfig::node` and refuses any join that disagrees.

Reusing a node number after a node is gone for good is safe for data because
the stint changes. Over TLS, a retired node number may be reused once the
previous node's certificate has been revoked on a configured peer CRL (which
refuses new handshakes and closes open links on reload; see
`crates/server/tests/peer_revocation.rs`), has expired, or the fleet's trust
roots have been rotated (when no peer CRL is configured, TLS peer
authentication checks expiry and trust roots alone; D399).

## 2. Membership and startup: superblocks and the fleet block

### Membership source of truth

Each partition's membership lives inside that partition's own replicated log
and superblock pair (format 4; see [FORMATS.md](FORMATS.md)). No node-level
file or operator-edited configuration file decides which partitions a node
holds.

### The fleet block

A node holding zero replicas must still answer client hellos with `P`, the
routing seed, and `cluster_id`, refuse requests with useful routing hints, and
recover a formation list if a formation member loses both superblock copies.
Format therefore writes a **fleet block** at the root of every node's data
directory, maintained as a two-copy pair under the same write order as a
superblock pair (write one copy, sync, write the second copy, sync; on open,
repair a damaged copy from the whole one). It holds:

- a format version and per-copy checksum;
- `cluster_id`, this node's `NodeId`, `P`, and the routing seed;
- the formation placement: for each partition, its initial member list and each
  member's typed addresses (`USE_PEER = 1`, `USE_CLIENT = 2`, `USE_ADMIN = 3`);
- the format timestamp.

The fleet block is binary, checksummed, and written offline by `zr-ctl format`
(no remote HTTP formatting or enrollment subcommand exists). A node never
modifies its fleet block on its own, and operators never edit it by hand.

### The table hint file

Every node writes its current placement table to `fleet.hints` at the root of
its data directory when the table has changed, at most once every 10
`table_interval`s. It is a single checksummed file replaced by atomic rename. A
missing or damaged `fleet.hints` is ignored. It is strictly a hint and never
decides what a node holds.

### Startup sequence

When a node starts, it runs these steps in order:

1. **Read the fleet block.**
   - *Absent:* the node is unformatted. It sends a server hello without `P`,
     seed, or `cluster_id`, and refuses client requests with `Stopped` (`"not
     formatted"`). Format its data directory offline with `zr-ctl format` before
     starting a formation member, or start a new empty node via
     `GroupConfig::node`.
   - *One copy damaged:* overwrite the damaged copy from the whole copy and
     sync before proceeding.
   - *Both copies damaged:* refuse to start with an error naming the file.
2. **Validate configuration.** If configuration names a node number,
   `cluster_id`, or `P`, every value must match the fleet block; otherwise
   refuse startup naming both values. Any peer list in the configuration file
   is ignored for determining held partitions (it is an input to `format` only).
3. **Scan partition directories.** Read each partition's superblock pair:
   - *Member or learner:* start the replica.
   - *Retired or tombstone (left by `forget`):* keep the record and answer
     peer/client traffic as retired without starting an active replica.
   - *No whole superblock copy:* apply the group healing rule, treating a node
     as a formation member if and only if the fleet block's formation placement
     lists it for that partition.
   - *Mismatched `cluster_id`:* refuse startup.
4. **Seed the placement table.** Populate each slot first from step 3's own
   records, then from `fleet.hints` (below own records), then from the fleet
   block's formation placement (lowest rank).

If a node loses its entire disk (fleet block and all superblocks), treat it as
a new node: wipe it and start it empty via `GroupConfig::node` (learning live
placement over its feeder link), then either replace its lost replicas onto a
distinct `<new-node>` with `zr-ctl replace` (or `zr-ctl move`), or drain them
with `zr-ctl rebalance --without <lost-node>` followed by fresh-stint moves back
onto the wiped node.

### Alternatives not chosen

- *Recomputing formation placement from configuration at each start:* breaks as
  soon as membership changes after format, and makes an operator-edited file
  control startup.
- *A fleet-wide consensus group for membership:* introduces a second consensus
  log when every authoritative membership list already lives in its partition's
  log.

## 3. Links and placement table exchange

### Shared links and the sharing graph

Exactly one peer link exists between any two nodes that share at least one
partition, carrying traffic for all partitions they share. The peer address
book derives from the records held by the node, plus return addresses for
learners, removed replicas, and moved members. When two nodes no longer share
any partition, the link closes once no record names the peer.

The *sharing graph* has vertices for nodes holding at least one replica and an
edge between any two nodes that share a partition. Placement updates propagate
only along the sharing graph and feeder links. If the sharing graph becomes
disconnected, nodes on different sides stop learning new hints from each other;
nothing is answered wrongly, though clients may need more hops or another seed.
The default ring placement never disconnects the graph, `rebalance` refuses to
plan a disconnecting move, and `move` rejects one without `--yes`.

A node's link count is capped by `max_peers`, so total link-queue memory is
bounded by `max_peers` times `LinkConfig::protocol_max_bytes` (`64 MiB` default)
plus `8 MiB` control and `32 MiB` bulk (with no shared atomic on every
partition frame; `2×` on active Linux RDMA sessions). On the ring placement
each node has `2(R - 1)` peers; after rebalancing, at most `(R - 1)` times its
replica count.

### Empty nodes and feeder links

A node holding no replicas (newly started via `GroupConfig::node` or drained
via `zr-ctl rebalance --without`) stays outside the sharing graph until it
receives its first replica:

- Start the empty node with `GroupConfig::node` (matching `cluster_id`,
  partition count, and routing seed); it populates its placement table via
  feeder-link gossip and persists `fleet.hints` locally once learned.
- While empty, the node maintains one **feeder link** to a replica-holding node
  chosen by lowest rendezvous rank of `(cluster_id, self_node, candidate)`,
  preventing all empty nodes from piling onto a single feeder.
- The empty node sends a peer hello, receives gossip pushes like any other peer,
  and exchanges digests at link-up and every `table_interval`. The feeder counts
  it under `max_peers` and meters digest answers through the non-member move
  meter ([Move limits and metering](#move-limits-and-metering)). When the node
  accepts its first replica, the feeder link closes.

### Gossip message transport and node-level frames

Placement gossip travels over the shared peer links as **version-2 peer
partition messages** defined in `crates/cluster/src/message.rs` (optional
rule-5 tags in the **control** traffic class):

- **Tag `20` (`GossipPush`):** pushed encoded placement `Entries` wire bytes
  (non-empty, bounded by `Body::GOSSIP_MAX_PAYLOAD_BYTES` = 1 MiB).
- **Tag `21` (`GossipDigest`):** partition count `P` and canonical placement
  `Digest` bytes (bounded by `Body::GOSSIP_MAX_PAYLOAD_BYTES`).
- **Tag `22` (`GossipDiff`):** differing encoded placement `Entries` sent in
  reply to a digest (bounded by `Body::GOSSIP_MAX_PAYLOAD_BYTES`).

Node-level frames (bit 31 of the `u32` frame length set, carrying `u8 kind`,
`u8 version`, and `u32` CRC-32C) carry only the link `Hello` (kind `1`) and,
on Linux glibc, RDMA control frames (kind `5`). Kinds `2..=4` were reserved in
an early design and are **never sent**; readers skip unknown node-frame kinds
by length without closing the link.

`cluster_id` is an identity, not a credential (every formatted server hello
publishes it). On plain peer links without TLS, any sender able to reach a peer
port can prove a connection and inject gossip messages; plain peer links belong
strictly on trusted networks.

### Push and digest exchange

- **Traffic classes.** Pushed entries (`GossipPush`, tag `20`), digests
  (`GossipDigest`, tag `21`), and digest diffs (`GossipDiff`, tag `22`) all
  travel in the **control** traffic class.
- **Push on change.** When a node's slot rises in rank, it pushes the entry to
  every link peer except the sender, coalesced per peer over a 10 ms link tick.
  Receivers propagate only entries that rise, so floods terminate naturally.
  Node entries are pushed only when marks change, never on a timer.
- **Targets.** Pushes and digests go only to link peers: the peers the
  node's address book has given its links, and the fixed formation's
  replicas. A node that the table names but the node has no link to is not a
  target, and reading the protocol version of a target's link is one lookup.
- **Node entries kept.** A node keeps a node's entry only for itself, for its
  link peers and for the members its table's partition entries name, and for
  at most `GossipConfig::max_nodes` nodes (default 4,096). A node entry that
  a peer sends for any other node is dropped, counted
  (`GossipStats::nodes_dropped_unknown`, or `nodes_dropped_at_limit` at the
  limit) and not sent on. A partition's entries are merged before the node
  entries of the same message, so an entry that names a new member lets that
  member's node entry in. Every `table_interval` a node drops the entries of
  nodes that have left that set (`nodes_pruned`). So `/admin/placement`
  lists a node without replicas only on its link peers; `zr-ctl rebalance`
  accepts `--node <id=admin>` to supply an admin address for such a node.
- **Node entries are their node's own.** A node never takes its own entry
  from a peer, and takes a link peer's entry only from a message whose
  `from` is that peer; a member it has no link to is still learned through
  relays, ranked as before. Such an entry from another peer is dropped and
  not sent on; it is counted (`GossipStats::nodes_dropped_not_owner`) if it
  would have changed the marks held (the node's own entry ranked above the
  one held, or a link peer's at a higher version), else it counts as kept. A node
  that restarts publishes at version 1 while its peers may hold a higher
  one: it notes the highest version of its own entry that a peer offers
  (`PlacementGossip::own_version_offered`) and publishes its next entry
  above it. An offer raises that version to at most 2^32 above the
  version the node holds for itself, and never above `u64::MAX - 2^32`, so
  an entry a peer forges at the highest version cannot leave the node
  without versions to publish at. While the direct link to a link peer is down, a node keeps that
  peer's last entry, so after `spread_stale` it counts that peer as stale
  while others do not.
- **Digest repair.** Every `table_interval` (default 1 s), a node sends a
  digest to one link peer in round-robin order, and also sends a digest
  immediately whenever a link comes up. The peer returns differing entries; the
  sender adopts higher-ranked entries and replies with any entries where it
  holds a higher rank.
- **Digest layout and bounds (`crates/core/src/placement/digest.rs`).**
  - A 4-byte `u32` resume point (`< MAX_PARTITIONS` for a partition number,
    `MAX_PARTITIONS + node` for a node entry).
  - One 8-byte `fnv1a64` hash for each span of `RANGE = 64` partitions, plus
    one for each of `BUCKETS = 16` node buckets (`node % 16`).
  - Zero-padded to at least `MIN_DIGEST = 512` bytes. The one legal length is
    `digest_len(P) = max(512, 4 + 8 * (ceil(P / 64) + 16))`. Any digest of
    another length is dropped and counted.
  - A node answers at most **one digest per peer per `table_interval`**; extras
    are dropped and counted.
  - Each answer carries differing ranges and buckets starting from the resume
    point and is capped at `ANSWER_FACTOR = 16` times `digest_len(P)` (about
    10 KB for `P = 4,096`, where `digest_len` is 644 bytes — roughly 40 entries
    at ~250 bytes each, estimated). If truncated, the answer records the cut
    point and the requester resumes there on its next digest.
  - An empty node with a warm `fleet.hints` catches up in
    one `table_interval` when missing entries fit one answer; starting completely
    blank at `P = 4,096` takes roughly 100 intervals (estimated).

### Alternatives not chosen

- *Node-frame kinds `2..=4` instead of control-class tags `20..=22`:* kinds
  `2..=4` remain reserved and unsent; optional version-2 rule-5 tags `20..=22`
  reuse existing peer message framing, CRC checks, and control-class queuing
  while older version-2 peers drop unknown tags cleanly.
- *A full mesh of `n(n - 1) / 2` links:* unnecessary connection growth.
- *Uncoalesced floods:* a node failover changes roughly `P / n` leaders at once.
- *Polling the administration listener from empty nodes:* administration ports
  are restricted to loopback or administrator certificates.
- *Unbounded digest answers:* allowed small digests to amplify into full-table
  (~1 MB at `P = 4,096`) replies.

## 4. Non-holder responses, table ranking, and correction

### Table entries and total rank order

For each partition `0..P`, `Table` holds the highest-ranked `Entry` known:
epoch, member list (`MAX_MEMBERS = 15`, up to `MAX_ADDRESSES = 3` typed
addresses of at most `MAX_ADDRESS = 128` bytes each, `MAX_ENTRY = 7_168` bytes
total), last-heard leader and view, a `u64` **correction count**, source (`own`,
relayed, hint file, or formation placement), and the raw encoded entry bytes as
originally written.

Entries are ranked by the total order:

```text
(count, epoch, view, fnv1a64(raw_bytes), raw_bytes)
```

- `fnv1a64` is standard 64-bit FNV-1a with no finalizer, fixed permanently and
  pinned by unit tests. Raw bytes break hash ties so every node selects the
  exact same winner and digests converge.
- Relays forward raw bytes without re-encoding, so mixed versions compute the
  same rank.
- Two entries have **other contents** when they differ in first-version fields
  only (`epoch`, member list, `view`, or `leader`). Future appended fields are
  hashed and carried but excluded from disagreement checks so mixed versions
  cannot trigger endless corrections.
- Two distinct member lists for the same epoch cannot both be committed; a node
  observing one records a health conflict, keeps the higher-ranked entry, and
  lets the partition's primary correct it.

### Holder writes and primary correction

- **Normal status only.** A holder writes an own entry only when it is a member
  in normal status (`leader()` is `Some`), recording the view in which that
  leader was heard as primary. Nothing is written during a view change, nor by
  a learner, healing, idle, or retired replica.
- **Strictly rising.** A holder writes only when its entry outranks its slot.
  When its own `(epoch, view)` is at least the slot's, it writes
  `max(own_count, slot_count)` — including on its first write after a restart,
  inheriting any count restored from `fleet.hints`.
- **Correction count.** Starts at `0`. Without it, a bogus entry with an
  inflated epoch could never be displaced. Only `p`'s primary raises `count`,
  driven by a **level-triggered** check whenever its slot disagrees with its
  own entry (either outranking it with other contents, or tying on
  `(count, epoch, view)` with other contents).
  - *Evaluation points:* becoming primary in normal status; each own entry
    write; each slot-change notice from the placement thread; and every
    `table_interval` while disagreement persists after a check that raised
    nothing.
  - *Rate limit:* at most one check in flight per partition, starting at most
    once per `table_interval`.
  - *Confirmation:* the primary runs a linearizable read through its group core
    (`Replica::read`: heartbeat quorum round per D318, or lease per D381). On
    `ReadReady`, if still primary of the same `(epoch, view)` with no higher
    committed epoch in its log, it writes its own entry at `count = slot_count
    + 1` and pushes it. On `ReadFailed`, refusal (e.g., an open membership
    change), or role change, it raises nothing; a deposed primary cannot raise
    the count.
  - *Adoption:* every holder whose own `(epoch, view)` is at least as new as a
    higher-count entry re-writes and pushes its own entry with that count so
    future legitimate updates outrank the corrected entry with no extra read.
  - *Upper limit (`u64::MAX`) and sender authority:* `PlacementGossip` refuses
    incoming partition entries at `u64::MAX` (and unconfirmed jumps past
    `u64::MAX - 2^32`) from wire frames and `fleet.hints`, holders ignore
    entries from non-members while tracking a bounded disagreement to heal them,
    and non-holders directly linked to every member of a slot reject
    count-raising updates from non-members (`GossipStats::entries_dropped_not_member`,
    `entries_dropped_count_limit`; D793). An entry reaching `u64::MAX` inside
    the core table cannot be raised further and is cleared by stopping every
    node, removing every `fleet.hints`, and restarting.

**Convergence bound.** Once `p`'s primary stays in normal status in one view
and all sharing-graph and feeder links are up (`t0`), every node holds the
corrected entry by `t0 + 3 * table_interval + 1 read round + 2 floods`
(estimated ~3 s at the 1 s default `table_interval`): link-up digests bring any
wrong entry to the primary within one interval, the check begins within the
second interval, finishes in one read round, and floods across the graph (with
the third interval covering a push dropped across a transient link bounce).

| Relayed entry vs. holder's own record | Backup / learner / healing / idle | Partition primary |
|---|---|---|
| Lower epoch | Does not replace by `(epoch, view)`; if `count` is higher, adopt `count` onto own entry and push. | Same. |
| Same epoch, different record | Count conflict in health; keep higher-ranked entry and relay. | Same, plus level-triggered confirmation check; raise `count` once confirmed. |
| Same `(count, epoch, view)`, other contents | Keep higher-ranked entry; raise nothing. | Level-triggered check; raise `count` once confirmed. |
| Same epoch, higher view | Keep as leader hint (holder may lag a view change). | Level-triggered check; raise `count` only if confirmed. |
| Higher epoch | Keep in table (holder may lag or have been removed). | Level-triggered check. |

In every case, the placement table never feeds into `crates/cluster` and never
changes what a node holds. Only the replication protocol moves a replica's
membership or view.

### Placement thread and zero-overhead hot path

One **placement thread** per runtime is the table's sole writer. Partition
threads enqueue own entries and primary corrections; link threads enqueue
received placement gossip messages (tags `20..=22`). The placement thread merges updates, pre-encodes
each new entry's wire refusal bytes (both code 13 TLV fields and code 2 detail
text), swaps the partition's atomic slot (`ArcSwap`), increments the table
version, notifies held partition threads on slot changes, drives digest timers
and `fleet.hints` writes, and copies snapshots of lists and marks for leader
spread calculation.

**The table is never read for a partition the node holds.** A refusal for an
unheld partition reads one atomic slot guard and copies pre-encoded bytes, with
no lock and no writer contention even under a flood of misrouted traffic.

### Behavior across all request paths

| Path | Never held on this node | Previously held (retired / tombstone / dropped learner) |
|---|---|---|
| Native request (command, query, subscribe, blob) | Partition queue is closed; failure path loads table slot once and returns code 13 (or fallback per [Section 5](#5-wire-protocol-notleader-and-server-hello)). | Empty-slot loop returns code 13 from the higher of the retired/tombstone record and the table slot. |
| `Members` query | Refused with code 13. `Members` is answered only from a holder's own record. | Same. |
| `ATTACH` (partition-affine connection) | `ATTACHED` with code 13 and no fields. | Same. |
| Peer link message | Dropped. | Answered by retired-replica notice (or dropped for a dropped learner). |
| In-process `View` read | `StoreError::NotHeld(p)`. | Same, once the follower empties the part. |
| `Runtime::placement(p)` | Returns the table entry. | Same. |
| HTTP and other bindings | Redirects to field 1 **only** when the answer is marked `own` (field 6). From a relayed table entry, returns `503` with no redirect address, because HTTP clients do not verify `cluster_id`. | Same. |

## 5. Wire protocol: `NotLeader` and server hello

### Extending `NotLeader` (code 13)

To a client that advertises `CAP_NOT_LEADER` in its hello, outbound tag `9`
with refusal code `13` appends a `var`-length-prefixed TLV field block after
the existing leader hint:

```text
9 refused   u8         code (13)
            u32        retry-after ms
            var+bytes  detail
            var        leader hint: 0 for none, n + 1 for node n
            -- hint-only form ends here --
            var        length of the field block, in bytes
            field block (non-decreasing field ids; only id 5 repeats):
              each field: var id, var length, value
              1  address    bytes   hinted leader's client address
              2  partition  u32
              3  epoch      var
              4  view       var     view in which the leader was heard as primary
              5  member     var node + client address bytes (may be empty);
                            one per member, in record order
              6  own        empty   present only when answered from own record
                                    by a member in normal status
              7  count      var     entry correction count; omitted when 0
            unknown field ids are skipped by their length
```

Extending code 13 avoids duplicating refusal handling across clients, gateways,
bindings, and affine attach paths, because a client reacts the same way to a
backup and a non-holder: route to the named leader and learn the members.
Prefixing the block with a `var` length keeps [WIRE.md](WIRE.md)'s rule that
nothing untyped trails a tag's fields and lets future versions append fields
cleanly. A refusal grows by roughly 30 bytes per member (estimated), copied
from pre-encoded slot bytes.

### Three per-connection compatibility forms

Each connection tracks which form the client negotiated (preserving the legacy
opt-in signals in [WIRE.md](WIRE.md) section 4 until 1.0):

| Client signal | Response when `NotLeader` applies |
|---|---|
| None | Code 2 (`Stopped`), with detail text naming the leader and members. |
| `PING` with body `zr1 reads 13`, or WebSocket subprotocol `zr.v2` (D360) | Code 13 **hint-only form** (ends immediately after the `var` leader hint); detail text names addresses for operators. |
| `CAP_NOT_LEADER` in client hello | Code 13 with `var` length and TLV field block. |

### Server hello `cluster_id`

Once formatted, the server hello includes `cluster_id` as a `var` field (no
extra capability bit is needed; clients ignore unknown hello fields). Before
format, `P`, the routing seed, and `cluster_id` are omitted.

### Address provenance

Every address stored in a node's table comes verbatim from a committed
membership record — never from an unverified single-node hint or a link
opening's advertised address. Over TLS, every relay is authenticated by the
fleet authority. Over plain peer links, because `cluster_id` is public, a
network attacker reaching a peer port can inject entries or pin a slot at
`u64::MAX`; plain peer links must run only on trusted networks. A node entry
carries no proof of who wrote it, so a peer can still relay a made-up entry
for a member the receiver has no link to; only the receiver's own entry and
its link peers' are tied to the sender. Two client-side
defenses harden routing further: a holder's `own` answer overrides a relayed
entry after one failure, and clients verify `cluster_id` on every connection.

### `zr-ctl placement`

`zr-ctl placement` reads the placement table via `GET /admin/placement` on the
administration listener given by `--addr`. It prints each partition's epoch,
view, leader, members, and source, followed by the node summary (`REPLICAS`,
`PRIMARIES`, `DRAINING`, `CAUGHT_UP`, `UNHEARD`). Use `zr-ctl members` to
inspect per-partition learners and live replica state. Options:
`--partition <p>`, `--node <id>`, `--timeout <dur>`, `--json`.

### Partition-affine connections on partition departure

When a replica of `p` ends on node `S` (retired by replacement/removal or
dropped as a learner), the partition thread executes three steps before
dropping the member:

1. **Refuse in-flight requests** with code 13 (in each client's negotiated
   form), using the higher of the adopted record and the table slot. These
   refusals go out ahead of `GOAWAY`.
2. **Close `p`'s dock.** Subsequent `ATTACH` requests for `p` receive
   `ATTACHED` with code 13 and no fields.
3. **Send `GOAWAY` code 13** (or code 2 to clients that gave no code-13 signal)
   with text naming the next leader on every attached connection of `p`.

On receiving `GOAWAY` 13, the client drops the attached connection, marks `p`'s
route stale (clearing leader while keeping member hints), sends its next
request on an ordinary connection, follows code 13 within the hop bound, and
re-attaches at the new leader lazily. Unanswered in-flight requests have an
unknown outcome and are retried only when safe. No full address map is sent in
the server hello, because it would send `P * R` entries per connection and go
stale on every move.

## 6. First placement at format

`zr-ctl format` runs offline against a node's local data directory (no remote
HTTP formatting and no `--placement` flag exist):

```text
zr-ctl format --dir <path> --cluster-id <id> (--partition <p> | --partitions <P> [--replicas <R>]) --node <id> --members <spec> [--routing-seed <32-hex>] [--peer-admin <addr>...] [--store <batches|segments>] [--confirm-unreachable] [--no-peer-check] [--json]
```

Unless `--no-peer-check` is passed, `format` checks peer administration
endpoints given via `--peer-admin` (or derived from `--members`) and refuses
if any peer already belongs to a group or is unreachable without
`--confirm-unreachable`.

- **Ring (`crates/core/src/placement/ring.rs`).** When `--partitions <P>` is
  given (with optional odd `--replicas <R>`, `1..=15`), sort the fleet's nodes
  by `NodeId` into `v[0..n)` (requiring `R <= n`) and assign partition `p` to:

  ```text
  [v[p mod n], v[(p + 1) mod n], ..., v[(p + R - 1) mod n]]
  ```

  Because the first member leads the first view, both replica counts
  (`floor(PR / n)` to `ceil(PR / n)`) and first-view primary counts
  (`floor(P / n)` to `ceil(P / n)`) are spread within one of even. Consecutive
  nodes share partitions, so the sharing graph is connected, and there are only
  `n` distinct replica sets (fewer simultaneous-loss copysets than random
  placement).
- **Single partition.** Pass `--partition <p>` to format one partition's
  explicit `--members` list directly.
- **Writes.** `format` writes `fleet.block` and the formation superblocks for
  this node's assigned partitions directly into `--dir`.

Failure-domain placement (zones and racks) is deferred as a future placement
rule option.

## 7. Views, sinks, and subscriptions

### Views

Each view lives only on nodes that hold its partition.

- **One persistent slot per `(view, partition)`.** At startup, the runtime
  allocates one optional slot (`RwLock<Option<SharedView>>`) for every
  partition `0..P` of each configured view (`ViewEntry`), held or not, stored
  in a single `Arc<[RwLock<Option<SharedView>>]>` shared across every `View`
  handle regardless of when the handle was obtained. When a node starts with
  zero held partitions, `Handle::view(name)` defers name matching until the
  first partition opens and records each view's projection name.
  `View::partitions()` remains `P`, indexed directly.
- **Short-hold slot clone and read dispatch.** When a slot starts a partition's
  views (at node boot or on live `join` / `new_group`), it populates the slot in
  place; when the partition retires, drops a learner, or stops, it swaps in
  `None`. `View::get`, `View::scan`, and `View::checkpoint` clone the inner
  `SharedView` (`Arc`) and drop the slot read guard before acquiring the view
  store lock; `None` returns `StoreError::NotHeld(p)`, and `View::held(p)`
  checks whether slot `p` is currently populated. `SharedView`, `ViewStore`,
  and `ViewReader` traits are unchanged.
- **Resource reclamation.** An emptied slot's `SharedView` drops as soon as the
  last in-flight read completes, closing files and freeing memory without
  waiting for callers to drop their `View` handles. A read racing with emptying
  returns a value valid just before the partition left.
- **Why replace the slot in place?** Replacing the shared per-partition slot in
  place avoids taking a runtime-wide lookup lock on `View` handles obtained
  before a partition moved in while keeping `zero-rs-runtime` and
  `zero-rs-engine` at `#![forbid(unsafe_code)]` with zero external crate
  dependencies.

A partition slot's two runtime threads remain alive until process exit once a
replica has started in that slot (at most `2P` threads total), matching the
existing slot design and counted in health when idle.

### Sinks and tables

Sinks and application tables run only where their partition is held and attach
and detach dynamically with the slot (`LoaderInbox` spawns table loader threads
at startup even when zero partitions are initially held, linking a partition's
standby and closing its table readers when the partition retires). Maker
closures (`Builder::view`, `Builder::sink`) are invoked only when a partition
actually opens, never for empty or retired slots at startup, and `join` /
`new_group` validate replica configuration, snapshots, archives, views, and
sinks before writing any `superblock` or `learner.move` file to disk.
Because a replica seeded from a snapshot has log entries before the snapshot
skipped past (D380), a move builds the target's views and seeds its sinks from
an existing member while the target is still a **learner** (step 3 of
[Seven-step move protocol](#seven-step-move-protocol)), before transferring leadership or
registering the membership change. Leader-only sinks store their progress
inside the partition's replicated state, so a new primary resumes without extra
seeding.

### Subscriptions

Subscriptions are held by the primary. On transfer or step-down they end with
`NotLeader` naming the next primary, and clients resume from their last seen
position using `subscribe_after` (`after`). Because a move transfers leadership
before registering the replacement, subscriptions see a move simply as a
leadership transfer.

## 8. Moving partitions, leader spread, and rebalancing

### Seven-step move protocol

`zr-ctl move <p> <from> <to>` supports `--at`, `--from-admin`, `--peer`,
`--client`, `--admin-addr`, `--from-stint`, `--hold`, `--max-moves`, `--views`,
`--timeout`, `--yes`, `--keep`, `--keep-learner`, `--cancel`, `--stop-after`,
and `--json`. Every move has a unique identity:
`(p, from, from_stint, to, to_stint)`. Sequencing is implemented as a pure
state function `MoveStep` in `crates/core/src/placement/moves.rs` (`7` steps,
`1..=7`, after pre-flight validation), shared by
`zr-ctl` and the simulated operator. Each step re-reads `members` first so an
interrupted move can be re-run safely from any point.

To keep two concurrent moves targeting the same node from sharing or dropping
each other's learner, a learner's superblock durably records the move's
`(from, from_stint)` at creation. Re-joining with the same record returns the
existing stint; joining with a different record is refused, naming the open
move and remedy.

0. **Check.** Verify `from` is a member, `to` is enrolled in the same fleet and
   not already a member, no other reconfiguration of `p` is registered, and the
   sharing graph remains connected (unless `--yes`). Refuse single-member
   partitions (`R = 1` must add then remove because a replacement leaves zero
   staying members). A two-member partition requires both members up.
1. **Join.** Join `to` as a learner recording `(from, from_stint)` durably and
   returning `to_stint`. Refused with `Overloaded` if `to` already holds
   `max_moves` learners. Learners never count toward quorums. Bulk traffic to
   `to` is metered from this point onward.
2. **Catch up.** The learner pulls a snapshot (or checkpoint) from a member and
   repairs the log tail.
3. **Views and sinks.** Once the learner installs its base, trigger the
   administration command (D380 rebuild) on `to` for every view and
   non-leader-only sink of `p` and wait until each follows `to`'s committed
   position.
4. **Transfer.** If `from` leads, transfer leadership to a staying member
   (preferring the `preferred_leaders` choice for the post-move table, else the
   staying member with fewest primaries). If another change is registered, wait
   up to `--timeout`; on expiry, stop and (unless `--keep-learner`) drop only
   this move's learner — first at the primary (refused if any registered change
   or open entry names its stint), then at `to` (refused if the superblock
   names another move).
5. **Register one replace.** Immediately re-check the leader (returning to step
   4 if `from` regained leadership) and register a single atomic replacement of
   `(from, from_stint)` by `(to, to_stint)` with `--hold`. Leadership spread
   cannot move leadership back to `from` because every primary must lead for
   `spread_interval` before spreading, and never spreads while a change is
   registered. A registration lost to a view change before entry hand-out is
   detected on re-read and registered again.
6. **Commit.** Wait until a majority of the **new** member list reports the new
   epoch as adopted and durable in its superblock pair (not merely in memory or
   in a placement table).
7. **Forget.** Unless `--keep`, re-query every member of the new list for its
   durable epoch immediately beforehand, then send `forget` to `from` with
   those proofs. If `from` is down, leave cleanup to `zr-ctl forget --all-safe`.

`--cancel` (before entry hand-out) sends a conditional drop naming this move's
exact expected change; the check and drop execute atomically on the partition
thread. If another change is registered, the drop is refused and `--cancel`
drops no learner. After hand-out, `--cancel` reports that the move committed.

A move uses **one `replace` reconfiguration** rather than separate add and
remove reconfigurations. Adding then removing passes through an even
four-member group (quorum 3, double write pause, stalled if either source or
target lags); a replacement keeps three members, so the two staying members
form a quorum of both the old and new lists throughout.

### Move limits and metering

- **`max_moves` (default 2).** Maximum concurrent learners held by one node,
  enforced at `join`.
- **`move_rate` (default 64 MiB/s until tuned by hardware benchmarks; see also
  [STATE_STORE.md](STATE_STORE.md#9-snapshots-resumable-catch-up-and-cluster-changes)
  for adaptive scaling on large disk-backed state stores).** One per-node token
  bucket metering **every bulk send whose addressee is not on the sending
  replica's current member list**: snapshot chunks, repair batches, header
  ranges over 64 KiB, and feeder digest answers. Member-to-member recovery
  repairs are never metered.
- **Marking and queueing.** The partition thread scans at most `R` node numbers
  on bulk sends only and attaches a deduplication key:
  `(partition, kind, snapshot_or_batch, offset)`. Marked frames go into a
  dedicated per-peer queue behind regular bulk. Duplicate keys already queued
  are dropped before queueing and counted. The marked queue holds at most two
  windows per `(peer, partition)` (8 MiB at default 4 × 1 MiB chunks); overflow
  drops and counts without blocking. Partition threads, protocol frames, and
  other partitions' bulk never wait on the bucket.
- **Wire and disk bounds.** Egress to non-members never exceeds `move_rate` per
  sending node; a learner pulling from multiple members can receive up to
  `R * move_rate` on disk. Because metering happens after reading a chunk from
  disk, disk reads follow the learner's back-off (window `W = 4 MiB`, cap
  `C = 16 * request_timeout = 1.6 s` at 100 ms default):
  - Stream share `r >= W / C` (2.5 MiB/s): at most four extra window reads per
    rate drop while doubling, then zero duplicate reads.
  - Stream share `r < W / C`: at most one extra window read per 1.6 s
    (`<= 2.5 MiB/s` overhead per stream).
  - Without learner back-off, duplicate reads could reach 40 MiB/s per stream.

### Deleting removed replicas (`forget` and tombstones)

A removed replica's data is deleted **only on operator command** (`move` step 7
or `zr-ctl forget --all-safe`), never on an automatic timer — after verifying
immediately beforehand that a majority of the next epoch's members holds that
epoch durably. `forget` removes the data and **keeps the superblock pair marked
retired** as a small **tombstone** (a few kilobytes per forgotten partition).
Without a tombstone, a forgotten formation member restarting with no superblock
would mistake itself for a lost disk and start an idle healing replica. A later
`join` to the same partition cleanly replaces the tombstone with a new stint.
`forget --all-safe` never deletes learners.

### Leader spread (`preferred_leaders`)

Both post-failover leader spread and `rebalance` phase 2 use one pure function,
`preferred_leaders(cluster, lists, marks) -> Leaders`
(`crates/core/src/placement/leaders.rs`), and one actor (each partition's
primary):

- **Eligible set.** Nodes holding at least one replica that are not `draining`,
  not `down`, and `caught_up`.
- **Cap.** `ceil(P / k)` over `k` eligible nodes when feasible, else the least
  feasible cap.
- **Four deterministic passes** (partitions ordered by hash of
  `(cluster_id, p)`):
  1. Keep present leader if eligible and under the cap (minimizes churn).
  2. Assign remaining partitions to their highest-ranked eligible member under
     the cap by rendezvous hash of `(cluster_id, p, node)`.
  3. Assign any still-unplaced partition via shortest augmenting paths (lowest
     `NodeId` first), raising the cap directly to the reached component's
     minimum if a search fails.
  4. **Floor pass:** raise every eligible node below `floor(P / k)` via
     shortest augmenting paths from donors above `floor(P / k)`, never raising
     any node above the cap and never dropping any node below the floor. Any
     unmet floor is reported in health.
- **Off-thread execution and version gating.** While the first two passes are
  linear in `P * R`, crowded placements with long augmenting searches are
  quadratic in `P` in the worst case (`(3 P' + k + 3) L` links). The placement
  thread copies `Lists` and `Marks` at most once per `table_interval`, and a
  helper thread computes `Leaders` tagged with the table version read. A
  primary acts only when `Leaders::may_act` confirms the answer is at least as
  new as its partition slot's version.
- **Actor preconditions.** A primary transfers leadership to `preferred(p)`
  only when: `preferred(p)` is another member heard within two heartbeats with
  all views and sinks live; this primary has led `p` for at least
  `spread_interval` (30 s) regardless of how it took the lead; and no
  reconfiguration of `p` is registered.
- **Node marks and `down` detection.** Each node publishes a versioned
  `NodeEntry` pushed on change:
  - `draining`: operator flag.
  - `caught_up`: every member replica is in normal status with durable head
    within `pipeline` batches (default 64) of the primary's last-sent commit
    point; cleared only after remaining behind for `alive_interval` (5 s).
  - `unheard`: link peers from which no proven frame or keep-alive arrived for
    `spread_down` (30 s).
  - A node `X` is **`down`** when strictly more than half of `X`'s link peers
    (per the shared table) list `X` as `unheard`.
  - A digest-only `counter` (incremented every `alive_interval`, never pushed)
    reports liveness age for health without deciding `down` directly (across
    diameter `d` and max peer degree `m`, digest lag can reach
    `d * m * table_interval`, e.g., 50 s across one link at `m = 50`). If a
    correlated failure drops `X` together with half or more of its link peers,
    a peer whose counter has not advanced for `spread_stale` (default 10 min)
    stops voting, allowing the survivors to mark `X` down. During that gap, up
    to two rounds of primary transfers may occur before settling; health warns
    whenever `spread_stale` is below twice the computed counter age bound.

### Rebalancing (`zr-ctl rebalance`)

`zr-ctl rebalance --plan` invokes `plan` (`crates/core/src/placement/plan.rs`):

- **Phase 1 (replicas).** First move every replica off `--without` nodes to the
  least-loaded eligible node not holding that partition while preserving
  sharing-graph connectivity. Then repeatedly move one partition (preferring a
  non-led, lowest-numbered partition) from the most-loaded eligible node `h`
  to the least-loaded node `l` (`count(h) - count(l) >= 2`) that keeps the
  graph connected (checked by union-find). Each move decreases the sum of
  squared replica counts by at least 2, guaranteeing termination with every
  eligible node holding `floor(T / k)` to `ceil(T / k)` replicas (unless no
  connectivity-preserving move exists, in which case the planner stops and
  explains what remains uneven).
- **Phase 2 (primaries).** Apply `preferred_leaders` to the planned lists. For
  uniform `R`, Hall's marriage condition guarantees both `ceil(P / k)` cap
  feasibility and `floor(P / k)` floor feasibility after Phase 1.
- **`--apply`.** Runs planned moves **one at a time**, each forgetting its
  retired source unless `--keep` is set, and transfers leaders directly
  (`--now` is accepted as a compatibility alias for `--apply`'s immediate
  leader transfers). Any move whose retired source could not be forgotten
  immediately (unknown or unreachable admin address) is listed under
  `forget pending` in `--apply`'s final report. It does not run
  `forget --all-safe` up front, and no rebalance ever starts automatically.

## 9. Scope of changes in `crates/cluster`

| Concern | Location | Reason not in `crates/cluster` |
|---|---|---|
| Per-partition membership & `primary_of` | `crates/cluster` | Part of per-partition reconfiguration. |
| Placement table messages | `crates/cluster/src/message.rs` (tags `20..=22`) + `crates/runtime/src/gossip.rs` | Optional version-2 rule-5 control-class messages; not per-partition consensus state. |
| Table type, rank, digest, planner, `MoveStep`, `Routes` | `crates/core/src/placement/` | Shared with `zero-rs-client`, which does not depend on `zero-rs-cluster`. |
| Placement table in `zr-ctl placement` | `GET /admin/placement` on `--addr` (per-partition learners via `zr-ctl members`) | Reads the node's placement table directly without adding fields to the core. |
| Move orchestration | `MoveStep` + `zr-ctl move` | Reuses single-step `replace` safely without a compound protocol path. |
| Non-member bulk metering | `crates/runtime` links & send hook | Transport shaping; protocol unchanged. |
| **Learner request timeout back-off** | **`crates/cluster/src/replica.rs`** | **The one addition beyond reconfiguration (see below).** |
| `max_moves` limit | Runtime admin `join` path | Per-node admission, not group consensus. |
| View/sink rebuild on learner | Runtime admin D380 command | Separate from group consensus. |
| Primary table correction check | `Replica::read` (D318, D381) | Reuses existing linearizable read confirmation. |
| Durable adopted epoch & tombstone | Runtime admin publication & `forget` | Format 4 superblock already stores role `retired`. |

**The single core change (learner timeout back-off).** A learner's snapshot
transfer, repair fetches, and header probe multiply `request_timeout` by a
per-stream factor (`1..=BACK_OFF_CAP`, where `BACK_OFF_CAP = 16`):

- Doubles after an incomplete timeout; halves (rather than resetting) after a
  request completes within half its current timeout so steady throttled streams
  settle without alternating timeout/reset waves.
- Only timeouts **at the cap** count toward `TRANSFER_TRIES` (4). At a 100 ms
  default `request_timeout`, a live stream survives down to one chunk every
  6.4 s (~0.16 MiB/s) without restarting from byte 0, and a dead source is
  abandoned after 7.9 s (`0.1 + 0.2 + 0.4 + 0.8 + 4 * 1.6`).
- A member's timeouts are never metered and stay at `request_timeout`.

**Fallback not built.** An explicit learner "ready" bit in the replication
protocol is unnecessary because step 3 builds views and seeds sinks while the
learner follows its committed position before registration. It remains only as
a fallback if a learner cannot advance its committed reader before being
registered.

## 10. Client routing and hop bounds

`Routes` (`crates/core/src/placement/routes.rs`) holds one cached `Route` per
partition (`count`, `epoch`, `view`, `leader`, `members`, `own` flag, `failed`
flag, stale flag) plus a `NodeId -> address` map:

- **Fleet pinning.** `GroupClient::with_cluster(id)` pins `cluster_id` up
  front; otherwise the client pins the `cluster_id` from the first server hello
  that carries one. Any connection returning a different `cluster_id` (or none
  after pinning) fails and is never retried as a hop target. If two configured
  **seed** nodes report different `cluster_id` values, all subsequent calls
  fail immediately naming both values. Learned addresses are never dialed until
  a `cluster_id` is pinned.
- **Target selection.** Route leader (if known, addressed, and not stale) ->
  another addressed member (rotating past failures) -> last responding node ->
  configured seeds in order.
- **Merging code 13 fields.** Merged by `(count, epoch, view)` (later replaces
  earlier on tie in the client cache). Once a relayed route fails (a node it
  named did not hold `p` or refused without field 6), an `own` answer (field 6)
  replaces the route regardless of rank, and no relayed entry replaces it again
  until a node of that own route fails. A refusal from the route's own leader
  at the same `(count, epoch, view)` clears `leader` so the next call tries a
  member.
- **Replies and `Members`.** `Accepted`, `Answer`, and `Subscribed` confirm the
  sender as leader. `Members` is queried only if fields leave a node without an
  address or every known member fails.
- **Hop bound (`MAX_HOPS = 3`).** Replaces D361's single-hop limit (which
  assumed every node held every partition). Once the queried node's table has
  settled (after push, link-up digest, or feeder push/digest):
  - First call for a partition: **at most 1 hop**.
  - Immediately after a move: **at most 2 hops** (e.g., retired tombstone ->
    new member -> new primary).
  - Third hop: reserved for a view change occurring mid-call.
  - Only requests permitted by `Message::safe_to_repeat` are retried.
- **TLS names.** A learned node is checked against its certificate name
  (`n<number>.<suffix>`, taking `<suffix>` from seeds if no explicit name is
  provided). Combined with `cluster_id` pinning, this blocks cross-fleet
  misrouting even under a shared CA; one DNS suffix per fleet is still advised.

## 11. Verification and guarantees touchpoints

### Simulation and runtime proof

Fleet behavior is validated in simulation over multi-replica nodes (5 nodes /
8 partitions and 7 nodes / 7 partitions on ring sets of 3) under node crashes,
stalls, lost disks, network partitions, asymmetric cuts, concurrent moves,
returning retired disks, and planted wrong table entries. `FleetWorld` drives
production `zr_runtime::gossip::PlacementGossip`, persists and reloads
`fleet.hints` via `save_fleet_hints` / `load_fleet_hints`, emits unheld
`NotLeader` refusals with `build_unheld_refusal` and decodes them through
`zero-rs-client`'s (`zr_client`) `RefusalRoute` TLV helpers
(`decode_refusal_route_entry` / `apply_refusal_to_routes`), combines
asynchronous published admin snapshots with `zr-ctl`'s shared snapshot combiner
(`move_state::combine_move_snapshots`), executes D380 view/sink rebuilds, and
exercises `Replace`, `Add`, `Remove`, and `NewAddress` moves while checking
seven fleet-level invariants alongside the per-group replication rules:

- **`NonHolder`:** non-holders answer client requests only with code 13 (or
  code 2 without opt-in).
- **`TableOrder`:** slot rank never decreases while a node runs; only committed
  records appear (absent planted faults); only members in normal status write
  own entries; only confirmed primaries raise `count`.
- **`Corrected`:** planted wrong entries (high epoch, wrong member list, high
  count, equal rank with different contents, across view changes and hint-file
  restarts) are corrected within the convergence bound; deposed primaries never
  raise `count`.
- **`MoveLimit`:** learners never exceed `max_moves`; at most one change
  registered per partition; concurrent moves never hijack or drop each other's
  learner or change.
- **`Routes`:** once settled, clients reach every primary within 1 hop (2 after
  a move) and never exceed `MAX_HOPS`; a wrong relayed entry causes at most one
  failed call before `own` answers win.
- **`Forgotten`:** retired data is removed only after a majority of the next
  epoch adopts it durably, and the retired superblock tombstone remains.
- **`Returned`:** a replica whose `(node, stint)` is absent from the active
  record is never counted and never answers clients except by refusal.

Loopback multi-runtime integration tests cover moves under load (both primary-
and backup-served snapshots), rebalancing onto a newly enrolled node, heartbeat
p99 under saturated `move_rate`, attached connections across moves, and cross-
fleet client rejection. Throughput and move-time benchmarks across 3, 6, and 9
nodes on dedicated hardware calibrate `move_rate`'s default (see
[BENCHMARKS.md](BENCHMARKS.md)).

### Touchpoints with `docs/GUARANTEES.md`

When runtime placement ships, [GUARANTEES.md](GUARANTEES.md) states:

- `P` and the routing seed are fixed at format; no split, no merge, no
  cross-partition transactions, and no automatic replica moves.
- The placement table is a hint; non-holders respond only with `NotLeader` (or
  code 2 fallback), and a stale table adds hops up to `MAX_HOPS` (at most 1 hop
  normally and 2 after a move once the queried node's table has settled).
- Native clients (`GroupClient`) accept replies only from their pinned
  `cluster_id` and fail all calls if configured seeds belong to different
  fleets; HTTP bindings redirect only on `own` answers.
- `cluster_id` is an identity, not a credential; over plain peer links, a
  sender reaching a peer port can modify the table, steer clients, or pin an
  entry at `u64::MAX`, so plain peer links require a trusted network.
- Removed replicas are refused; their data is deleted only by `forget`, keeping
  a retired superblock tombstone.
