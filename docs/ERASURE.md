# Context-bound sealing and cryptographic erasure

This document records the design for binding sealed records and snapshots to
their storage context and erasing all values of a placement key by destroying
its encryption key. Decisions named `Dn` refer to [DECISIONS.md](DECISIONS.md).

The additive context and decode-outcome types (`CodecCtx`, `SnapshotCtx`, and
`DecodeOutcome`) live in `crates/core/src/app.rs` (`zero-rs-core`). Envelope
version 2, canonical domain-separated associated data (facts, replies, and
snapshots), backward-compatible version-1 opening, permanent key tombstones
(`Tombstone`, `KeyState`, `KeyLookup`, `KeyStore`, `SealKey`), and the
non-self-destroying key selector (`scope`) live in `ext/seal/`
(`zero-rs-seal`, `#![forbid(unsafe_code)]`). Threading the context types
through `App` codec signatures, the partition engine, replication heartbeats,
the on-disk pending-erasure file, blob pins, and wire reply codes follows the
design recorded here.

## 1. Numbers

Every figure below carries its provenance mark: **M** measured, **D** derived
from format or protocol rules, **A** assumption, **E** estimated from
assumptions and derivations, and **T** design target. Estimates and targets are
**not** benchmark claims until measured and recorded in
[BENCHMARKS.md](BENCHMARKS.md); any missed target reopens the decision behind
it.

| Item | Figure | Provenance | Notes |
|---|---|---|---|
| Context passing for an unsealed application | 3 values by reference (`partition`, `key`, `position`), 0 heap allocations | **D** | Zero work added when the application does not wrap codecs in `Sealed`. |
| Sealed envelope wire overhead (v1 and v2) | 33 bytes per item (`1` version + `4` key id + `12` nonce + `16` tag) | **D** | Identical in v1 and v2; associated data is derived at seal/open time and never stored. |
| v2 AAD stack fast path | 0 heap allocations for routing keys `<= 256` bytes and all snapshots (`31` bytes) | **D** | Built in a fixed 292-byte stack array (`16` domain + `4` key id + `4` partition + `8` lsn + `4` length + `256` key). |
| Partition-thread cipher cost (128-byte fact) | ~0.1–0.3 µs | **E** | General AES-256-GCM estimate on hardware AES instructions (**A**); not measured here yet. |
| Partition-thread cipher cost (512-byte fact) | ~0.15–0.45 µs | **E** | General AES-256-GCM estimate on hardware AES instructions (**A**); must be measured alongside 128-byte facts. |
| Pending-erasure lookup | 1 lookup per skipped fact and per applied erasure record; 0 otherwise | **D** | No overhead on normal command execution or replay when no key is tombstoned. |
| Raw `(placement_key, q)` pair size | `<= 263` bytes (`<= 255` B placement key + `8` B position) | **D** | Under a prefix partition rule (`PartitionRule::MAX_PLACEMENT_KEY_LEN = 255`). |
| Pending-erasure on-disk entry size | `14 + key_len` bytes (`<= 269` bytes under prefix rules) | **D** | `2` B length + `8` B LSN + `key_len` + `4` B CRC-32C; 48 B fixed file header + trailer. |
| Pending-erasure file at 1,000,000 pending entries | ~51.5 MiB (54 MB, 40 B keys) to ~256.5 MiB (269 MB, 255 B keys) | **D** | Unbounded entry count; streamed beside each partition checkpoint so multi-year archive restores finish. |
| Timer cancellation pass at `q` | ~20 ns per timer (~2 ms for 100,000 timers), once per erasure | **E** / **T** | Target `<= 2 ms` (**T**). If measurements exceed target, add a secondary timer index keyed by placement key. |
| Idempotency repeat check after erasure | 1 in-memory lookup, only while an erasure is newer than the oldest remembered entry | **D** | Entries are retained so `idem_bytes` stays identical across every replica. |
| Low-water mark in `PrepareOk` | 8 bytes (`u64` LSN), 0 command-path cost | **D** | Carried in the peer protocol revision; `0` when absent or unreported. |
| Default `erase_deadline` | 24 hours after durable commit of `q` | **T** | Configurable upper bound so an absent member cannot delay key destruction indefinitely. |

## Summary of decisions

| Topic | Decision | Verification test |
|---|---|---|
| Envelope v2 & AAD ([Section 2](#2-sealed-envelope-v2-and-canonical-aad)) | Version byte `0x02`, same 33-byte overhead, canonical length-delimited domain-separated AAD for facts, replies, and snapshots; v1 stays readable only with explicit awareness and v2 never opens without context. | Golden byte vectors (v1 & v2, both ciphers); cross-domain, cross-partition, cross-position, and cross-key copy-paste refusal; truncation, trailing byte, and unknown version refusal; envelope fuzzing. |
| Context types & third outcome ([Section 3](#3-context-types-and-the-third-decode-outcome)) | `#[non_exhaustive]` `CodecCtx`, `SnapshotCtx`, and `DecodeOutcome<T> { Value(T), Erased { by } }`. Skip fact when `p < q` on same partition; reject `q <= p` or cross-partition `q` as fatal error. | Context-equality assertion at every decode site; unit/integration tests for `p < q`, `p == q`, `p > q`, and cross-partition `q`. |
| Non-self-destroying key rule ([Section 4](#4-non-self-destroying-key-rule)) | Erasure facts and co-recorded facts required to apply `q` are never sealed under the key they destroy; governed across partial-scope, all-scope, and unsealed modes. | Destroy scope key across all three deployment modes, then decode and apply record `q`; reject selecting the erased scope's key as `SelfDestroyingKey` or `DeploymentKeyMatchesScope`. |
| Order of erasure & deadline ([Section 5](#5-order-of-an-erasure-low-water-mark-and-deadline)) | Commit `q` -> wait for `q <= durable_commit` -> tombstone `(key_id, q)` -> destroy at `min(low_water > q, commit_time + erase_deadline)`. Unreported member counts as `0` (holds key back until report or deadline). | Memory-acknowledgement restart between `q`'s commit and durability; primary change before destruction; absent member past `erase_deadline`; `GroupStats` mark reporting. |
| Pending-erasure file ([Section 6](#6-unbounded-pending-erasure-list-beside-checkpoint)) | Self-framing CRC-32C-checked binary file (`pending_erasures.bin`) rewritten atomically beside each checkpoint, sorted by `(erased_at_lsn, placement_key)`, no entry-count cap. | Missing erasure fact at `q` stops the replica with a named error; restore with `>= 1,000,000` pending erasures completes; truncated or corrupted file fails closed. |
| Kernel state at `q` ([Section 7](#7-kernel-state-convergence-at-q)) | Cancel timers for the placement key; keep idempotency entries and return `ReplyErased` (or wire code `12` `Internal` for older clients); release blob pins tagged with that placement key. | Cluster replay comparing one replica holding the key and one without it: saved partition and blob pins match byte for byte at `q` and after `q` (blob pins: between replicas that replayed the log, [Section 7](#7-kernel-state-convergence-at-q)). |
| State-store convergence ([Section 8](#8-state-store-replica-convergence)) | A live member behind `q` whose replay would cross a destroyed key never replays across `q`; it installs a peer checkpoint at or past `q`. | Down member returning after `erase_deadline` behind `q` is installed from a peer snapshot and never replays across `q`. |

## 2. Sealed envelope v2 and canonical AAD

### 2.1 Wire layout

Version 1 and version 2 share the exact same 33-byte framing overhead:

```text
offset  bytes  field
0       1      version: 0x01 (v1) or 0x02 (v2)
1       4      key_id: unsigned 32-bit integer, big-endian
5       12     nonce: 96-bit unique nonce for key_id
17      n      ciphertext: exact length of plaintext
17 + n  16     tag: 128-bit AEAD authentication tag
```

Supported ciphers are unchanged: `AES-256-GCM` and `ChaCha20-Poly1305`, each
with a 256-bit key selected by `key_id`. Distinct key identifiers must always
map to distinct 256-bit key material, and a key identifier is never reused once
removed or tombstoned.

### 2.2 Canonical associated data

- **Version 1 (6 bytes, legacy):**
  `0x01 || kind (1 B: 1=fact, 2=reply, 3=snapshot) || key_id (4 B big-endian)`.
  Version 1 does not bind partition, position, or routing key.
- **Version 2 (length-delimited, domain-separated, little-endian integers):**
  - **Fact:**
    `b"zr-seal-fact-v2"` (15 B) || `key_id: u32 LE` (4 B) || `partition: u32 LE` (4 B) || `lsn: u64 LE` (8 B) || `key_len: u32 LE` (4 B) || `key: [u8; key_len]`
  - **Reply:**
    `b"zr-seal-reply-v2"` (16 B) || `key_id: u32 LE` (4 B) || `partition: u32 LE` (4 B) || `lsn: u64 LE` (8 B) || `key_len: u32 LE` (4 B) || `key: [u8; key_len]`
  - **Snapshot:**
    `b"zr-seal-snap-v2"` (15 B) || `key_id: u32 LE` (4 B) || `partition: u32 LE` (4 B) || `lsn: u64 LE` (8 B)

The three domain tags diverge at byte index 8 (`f`, `r`, `s`), making the
domains prefix-free. Binding `key_id` into the associated data authenticates
the header key identifier as defense in depth even if two key identifiers were
ever misconfigured with identical key material. Including `key_len` as a fixed
4-byte unsigned little-endian integer makes the encoding injective for
arbitrary binary routing keys (checked via `u32::try_from(key.len())`; keys
exceeding `u32::MAX` bytes fail closed without truncation). Before sealing or
opening, callers' `partition` and `position.partition` are verified equal; any
disagreement fails closed.

### 2.3 Backward compatibility and refusal rules

- **Context-free legacy API (`envelope::open`):** accepts version 1 only and
  returns `OpenError::Version(2)` when presented with a version-2 envelope. A
  version-2 envelope can **never** be opened silently without verifying its
  context.
- **Context-aware API (`envelope::open_with_context`):** reads both version 1
  (authenticating the 6-byte v1 AAD and honoring key tombstones) and version 2
  (authenticating the canonical v2 AAD and honoring key tombstones). This allows
  rolling upgrades over logs and snapshots written under version 1 without
  rewriting history.
- **Strict v2 API (`envelope::open_v2`):** accepts version 2 only and rejects
  version 1 with `OpenV2Error::Version(1)`.
- **Malformed envelopes:** inputs shorter than 33 bytes fail with `TooShort`;
  unknown version bytes fail with `Version(v)`; truncated ciphertext, trailing
  bytes, flipped bits, mismatched domain (`Fact` vs `Reply` vs `Snapshot`),
  mismatched `partition`, mismatched `lsn`, or mismatched `key` fail with
  `Authentication` via constant-time tag verification.
- **Header inspection:** `envelope::key_id` inspects version 1 only (keeping
  existing callers unchanged); `envelope::header` and `envelope::key_id_any`
  inspect both version 1 and version 2 (used by `References::count_any`).

## 3. Context types and the third decode outcome

### 3.1 Context types

- `CodecCtx<'a>` (`#[non_exhaustive]`): carries `partition: PartitionId`,
  `key: &'a [u8]`, and `position: Position`. Constructed with `CodecCtx::new`.
- `SnapshotCtx` (`#[non_exhaustive]`): carries `partition: PartitionId` and
  `position: Position` (the newest log position covered by the snapshot).
  Constructed with `SnapshotCtx::new`.

When wired into `App` codec signatures, every encode and decode site supplies
the exact context of the record or snapshot:

- Partition thread encoding inside the record writer (facts and replies), where
  `partition`, `key`, and `position` are already known.
- Log replay and standby `Core` application.
- View followers, subscriber catch-up followers, and blob pin followers.
- Deterministic simulator followers and consistency oracles.
- Idempotency repeat reply decoding on the partition thread.
- Partition snapshot creation and restore (binding snapshots via `SnapshotCtx`).
- Opening export sinks (`OpeningSink`).

Changing `App::encode_fact`, `App::decode_fact`, `App::encode_reply`,
`App::decode_reply`, `App::snapshot`, and `App::restore` is a breaking API
change over `0.2.0` and will be recorded in `CHANGELOG.md` when those
signatures flip.

### 3.2 `DecodeOutcome<T>` and the engine's four rules

`DecodeOutcome<T>` (`#[non_exhaustive]`) has two variants:

- `Value(T)` — decoded normally.
- `Erased { by: Position }` — the item's encryption key was tombstoned by an
  erasure committed at `by` (`q`).

When decoding a fact at position `p`:

1. **Error stops the replica.** Any `CodecError` or invalid envelope halts the
   replica, exactly as today.
2. **Valid erasure (`p.partition == q.partition && p.lsn < q.lsn`) skips the
   fact.** The fact is not applied to application state or tables, not projected
   into a view, not published to a subscriber, and not pinned by the blob pin
   follower. Raw sinks and archives still receive the stored bytes unchanged.
   Record-level kernel work still runs: a fired timer recorded in that record is
   removed, and the command's idempotency entry is written.
3. **Remember `(placement_key, q)` until `q` arrives.** For every skipped fact,
   the engine records `(placement_key, q)` in the persistent pending-erasure
   list ([Section 6](#6-unbounded-pending-erasure-list-beside-checkpoint)). When
   applying the record at `q`, that record must contain at least one fact for
   which `App::erases(&fact)` returns that placement key (the default returns
   `None`). If it does not, the replica stops with a named error rather than
   silently accepting a forged or premature tombstone.
4. **Non-future or cross-partition `q` is fatal.** If `q.partition != p.partition`
   or `q.lsn <= p.lsn`, decoding returns `OpenV2Error::InvalidErasure` (mapped
   to a fatal `CodecError`) and stops the replica.

Snapshots are whole-partition state and are never skipped as erased: a snapshot
referencing a tombstoned key fails with `OpenV2Error::InvalidErasure`.

## 4. Non-self-destroying key rule

A fact for which `App::erases(&fact)` returns a placement key, and every other
fact in the record at `q` required to apply that erasure, must remain readable
after the scope's key is destroyed. No fact in the record at `q` may be sealed
under the key that `q` destroys.

The sealing wrapper chooses keys according to the deployment's `SealMode`:

| Mode | Ordinary scope-local fact | Fact with cross-scope effect | Erasure fact / co-recorded facts at `q` |
|---|---|---|---|
| **A — Partial-scope sealed** (`PartialScope { deployment_key }`) | Sealed under the scope's own key if the scope has one; otherwise plain. | Sealed under `deployment_key` if configured; otherwise plain. | Sealed under `deployment_key` if configured (must differ from the erased scope's key); otherwise plain. |
| **B — All-scope sealed** (`AllScope { deployment_key }`) | Sealed under the scope's own key (refused if missing). | Sealed under `deployment_key`. | Sealed under `deployment_key` (refused if `deployment_key` equals the erased scope's key). |
| **C — Unsealed** (`Unsealed`) | Plain. | Plain. | Plain; erasure removes stored state only. |

Sealing refuses with `GuardError::SelfDestroyingKey` if any caller attempts to
seal an erasure fact under the erased scope's key, and refuses with
`GuardError::DeploymentKeyMatchesScope` if `deployment_key` shares an identifier
with the erased scope's key. Sealing with an already-tombstoned key id is also
refused (`SealV2Error::KeyErased`) before consuming a nonce.

## 5. Order of an erasure, low-water mark, and deadline

Every cryptographic erasure executes in strict order:

1. **Commit at `q`.** The application decides and commits the erasure fact in
   record `q` (sealed under a surviving deployment key or left plain per
   [Section 4](#4-non-self-destroying-key-rule)).
2. **Wait for durability (`q <= durable_commit`).** Under strict durability this
   coincides with commit. Under memory acknowledgement, where replies may be
   released before disk sync while `commit` remains the durable commit point,
   the key store **must not** tombstone or destroy the key until `q` is at or
   below the durable commit point. An operator restart between memory
   acknowledgement and durability therefore can never lose the erasure record
   after its key is gone.
3. **Tombstone `(key_id, q)`.** Once `q` is durable, the key store answers
   `KeyLookup::Erased { by: q }` for `key_id` and records a permanent tombstone
   `(key_id, q)` that survives key destruction and restarts. Conflicting
   tombstones for the same `key_id` at a different `Position` are rejected
   (`TombstoneError::Conflict`); repeating the identical `(key_id, q)` is
   idempotent. `Lsn(0)` is rejected (`TombstoneError::InvalidPosition`).
4. **Track the per-partition low-water mark.** Each backup includes in
   `PrepareOk` a `u64` (8 bytes) naming the oldest log position it could still
   need to replay from its own retained checkpoints or snapshots. The runtime
   exposes the minimum across all members via an additive call and in
   `GroupStats`:
   - A `PrepareOk` encoded at an earlier peer protocol version without the field
     decodes as `0` (no mark reported).
   - A member that is temporarily unreachable contributes the last mark it
     reported to the current primary.
   - A member that has not yet reported to the current primary (for example,
     immediately after a view change / primary failover) contributes `0`,
     holding key destruction back until it reports or until `erase_deadline`.
   - On a single-node runtime, the partition's low-water mark is its own oldest
     checkpoint replay position.
   - This mark governs operational cost (avoiding unnecessary snapshot installs)
     rather than safety; safety rests on step 5 and permanent tombstones.
5. **Destroy the key.** The key material is wiped and destroyed once **either**
   the partition's low-water mark strictly exceeds `q` (`mark > q.lsn`) **or**
   `erase_deadline` (default **24 hours**, **T**) has elapsed since `q` became
   durable, whichever comes first. An offline replica therefore cannot block a
   legally mandated erasure past `erase_deadline`. The tombstone `(key_id, q)`
   remains permanently. In `Runtime` (`Builder::erase_key_store`), each
   partition drives a durable `ErasureGate` persisted in `erasure_gate.bin`
   (`ZREG0002`, reading `ZREG0001` as well; CRC-32C-checked) across two `EraseKeyStore` stages
   (`KeyRingEraseStore` over `KeyRing::{mark_tombstoned, tombstone}`): Stage 1
   (`tombstone_scope` at `q <= durable_commit`) blocks new sealing immediately
   while keeping decryption material alive so live standbys apply `q` and save
   an immediate post-erasure checkpoint (`Replica::settle_newest`); Stage 2
   (`destroy_scope` on `LowWaterPassed` — propagated to backups via optional
   v2+ control tag `23` `Body::LowWater` — or `DeadlineElapsed`) wipes the key
   material while retaining the permanent tombstone.
6. **Never replay a live member across a destroyed key.** A live group member
   whose replay would cross a destroyed key (`EraseKeyStore::is_scope_destroyed`
   or `Core::set_stop_on_erased_fact`), or that rejoins after
   `erase_deadline` below `q`, pauses local replay and installs a checkpoint
   from a peer at or past `q` via `Replica::need_snapshot_at` (see
   [Section 8](#8-state-store-replica-convergence)). Rule 2's fact skip
   therefore executes only during offline archive restores (independent until
   joined to a peer) and lagging followers (views, catch-ups, blob pins).

## 6. Unbounded pending-erasure list beside checkpoint

Pending erasures live in a companion file named `pending_erasures.bin` stored
beside each partition checkpoint, with **no hard cap** on entry count so an
archive restore spanning years and `>= 1,000,000` erasures always completes.

### 6.1 Binary layout

All multi-byte integers are little-endian. Checksums use CRC-32C (Castagnoli).

```text
Header (24 bytes):
  0..8    magic:          b"ZRPE0001"
  8..12   version:        u32 = 1
  12..20  checkpoint_lsn: u64 (newest LSN covered by the companion checkpoint)
  20..24  header_crc32c:  u32 over bytes 0..20

Entries (0 or more, sorted strictly ascending by (erased_at_lsn, placement_key)):
  0..2    key_len:        u16 (1..=255 under Prefix; 0..=max_key under WholeKey)
  2..10   erased_at_lsn:  u64 (must be > checkpoint_lsn)
  10..10+k placement_key: [u8; key_len]
  10+k..14+k entry_crc32c: u32 over bytes 0..10+k

Trailer (24 bytes):
  0..8    magic:          b"ZRPEND01"
  8..16   entry_count:    u64
  16..20  rolling_crc32c: u32 (CRC-32C folded over all raw entry bytes in order)
  20..24  trailer_crc32c: u32 over bytes 0..20
```

An empty pending list is a valid 48-byte file (header + trailer with
`entry_count = 0`). Keeping distinct `(erased_at_lsn, placement_key)` entries
handles repeated erasures of the same placement key at `q1 < q2`: a skipped fact
at `p < q1` registers `(k, q1)` and one at `q1 < p < q2` registers `(k, q2)`.

### 6.2 Atomicity, recovery, and scaling to `>= 1,000,000` entries

- **Atomic rewrite:** at each checkpoint, write `pending_erasures.bin.tmp`, sync
  the file, atomically rename over `pending_erasures.bin`, and sync the parent
  directory before recording the new checkpoint as live.
- **Crash recovery:** remove any leftover `.tmp` file on open. Validate header
  magic, version, `header_crc32c`, matching `checkpoint_lsn`, each entry's
  `entry_crc32c`, strict `(erased_at_lsn, placement_key)` ordering,
  `erased_at_lsn > checkpoint_lsn`, trailer magic, `entry_count`,
  `rolling_crc32c`, and `trailer_crc32c`. Any truncation, trailing byte, or
  checksum failure stops open with a named error — never silently discard a
  pending erasure.
- **Bounded-memory replay:** because entries are sorted by `erased_at_lsn`,
  replay pops due expectations at `lsn == head.erased_at_lsn` in `O(1)`
  amortized time. Newly discovered `(placement_key, q)` pairs during replay go
  into a bounded in-memory buffer spilled into sorted runs merged with the
  companion file whenever memory reaches the spill threshold, so `1,000,000+`
  concurrent pending erasures complete within fixed RAM.

## 7. Kernel state convergence at `q`

The state compared for byte-for-byte replica convergence at and after `q` is the
entire saved partition (application state, idempotency table, and durable
timers) together with the partition's blob pin store.

A snapshot does not carry the blob pin store. A replica that installed one
(Section 8) keeps the pin entries its own store held, adds those of the facts
after the snapshot, and so matches the replicas that replayed only in the
saved partition, not in its pin store. Having run `keep_staged`, it removes
no released blob (item 3 below, D626).

When applying the record at `q` (on every replica alike — live, replayed with
the key, or replayed without the key):

1. **Durable timers:** cancel every timer whose routing key maps to the erased
   placement key under the partition's `PartitionRule`.
2. **Idempotency table:** keep every remembered entry under the erased placement
   key so entry count and `idem_bytes` stay identical across all replicas (the
   entries age out normally under `idem_entries` / `idem_bytes`). Mark entries
   decided before `q` under that placement key (or track `(placement_key, q)`
   while `q` is newer than the oldest remembered entry) so a repeated command
   returns `Outcome::ReplyErased { position }`:
   - Clients advertising support for the reply-erased wire code receive that
     dedicated code.
   - Earlier clients receive `Internal` (code `12`), matching the error an
     unreadable reply produces today.
3. **Blob pins:** extend the pin store entry format to record the placement key
   of the fact that pinned each blob. When the pin follower reaches `q`, release
   every pin recorded under the erased placement key. A blob still pinned under
   any other placement key remains pinned. A blob whose last recorded pin is
   released is not removed at `q`: a sweep removes it once the horizon has
   passed the later of the time of `q` and the expiry of every upload of it
   answered so far, unless a fact pins it again first. A store that may hold
   blobs named with no recorded pin (one that kept a blob for good outside
   `pin_for_key`, ran `keep_staged`, or was written by an earlier version)
   removes none (D626). What a store holds besides the pin entries is not
   part of the pin store compared across replicas.
4. **Application obligation:** the erasure fact at `q` must delete every effect
   of prior facts for that placement key and recompute from scratch any state
   outside the placement key that those facts touched (for example, a
   partition-wide timer or cross-scope index).
5. **Values only:** erasure destroys encrypted values (facts, replies, and
   tombstoned scopes' data). Routing keys stay in plain text inside archived
   records and store keys; layers above must keep personal data out of routing
   keys and timer keys.

## 8. State-store replica convergence

The disk-backed partition state store ([STATE_STORE.md](STATE_STORE.md)) relies
on every replica writing identical deterministic run files. A replica that
skipped erased facts before `q` writes different memtable batches, filters, and
run boundaries than a peer that held the key and applied those facts; subsequent
lazy-levelling merges do not restore identical file bytes.

Therefore:

- A live group member whose local replay would cross a tombstoned key **does not
  replay across `q`**. It requests a checkpoint transfer from a peer at a
  position strictly at or past `q` via the existing peer snapshot-install path
  (see [GUARANTEES.md](GUARANTEES.md), Replication).
- An offline restore from an archive builds its own independent store using
  rule 2's fact skip until it joins a group and receives a peer checkpoint past
  `q`.

Before reaching `q`, a lagging replica that skipped erased facts may differ from
a replica that applied them, restricted strictly to the erased placement key: a
read on a replica behind `q` may see older state of that placement key without
its last pre-erasure writes. At `q` and every position after `q`, both replicas
hold identical logical and saved partition state.

## 9. `docs/GUARANTEES.md` touchpoints

The following clarifications accompany full engine activation of erasure (staged
here for review before modifying [GUARANTEES.md](GUARANTEES.md)):

- **Subscriber delivery:** a subscriber receives every fact published under its
  topic whose placement key matches the command's placement key byte for byte,
  except facts erased by a later committed erasure record (which are skipped
  during catch-up and views).
- **Key destruction bound:** "The key of a placement key is destroyed at most
  `erase_deadline` after its erasure commits and becomes durable."
- **Lagging reads before `q`:** "Before an erasure position `q`, a replica that
  skipped erased facts may differ in that placement key only; a read on a
  replica behind an erasure may show the erased data without its last changes."
- **Values-only boundary:** "Cryptographic erasure covers sealed values only;
  routing keys remain in plain text in logs, archives, and store keys."
- **Replica recovery behind `q`:** a member that falls behind an erasure whose
  key was destroyed returns via peer snapshot/checkpoint install at or past `q`
  rather than replaying across the destroyed key.

## 10. Hardening additions: envelope v3, v1 cut-offs, Layer-1 block bound, Layer-2 MACs, and `testing` gating

### 10.1 Envelope version 3 (`fact_index`, `fact_count`)

Version 3 (`0x03`) retains the 33-byte envelope overhead and binds each sealed
fact to its zero-based position and total count within the enclosing log record:

- **Fact:**
  `b"zr-seal-fact-v3"` || `key_id: u32 LE` || `partition: u32 LE` || `lsn: u64 LE` || `fact_index: u32 LE` || `fact_count: u32 LE` || `key_len: u32 LE` || `key`
- **Reply:**
  `b"zr-seal-reply-v3"` || `key_id: u32 LE` || `partition: u32 LE` || `lsn: u64 LE` || `key_len: u32 LE` || `key`
- **Snapshot:**
  `b"zr-seal-snap-v3"` || `key_id: u32 LE` || `partition: u32 LE` || `lsn: u64 LE`

The stack AAD fast path grows from 292 bytes to 300 bytes (still zero heap
allocations for routing keys up to 256 bytes and all snapshots). `Sealed` writes
version-3 envelopes by default; `open_with_context` and
`open_snapshot_with_context` open v3, v2, and (when permitted) v1. Duplicating,
swapping, or dropping sealed facts inside a multi-fact record fails
authentication even if record lengths and CRC-32C are recomputed. Contexts where
`fact_index >= fact_count` fail closed with `ContextError::InvalidFactPosition`.

### 10.2 Per-key / per-partition v1 envelope cut-offs and strict mode

`KeyStore::allows_v1(id, position)` (default `true`) lets deployments bound or
end acceptance of legacy context-free v1 envelopes without rewriting history:

- `KeyRing::new_strict` / `KeyRing::forbid_v1` refuse v1 across the whole ring.
- `KeyRing::forbid_key_v1(id)` refuses v1 for key `id` at every position.
- `KeyRing::set_v1_cutoff(id, partition, max_lsn)` allows v1 under `id` only on
  configured partitions with `position.lsn <= max_lsn`. Policies persist across
  key tombstoning.
- `Sealed::seeded_by_os_strict` and `Sealed::with_nonces_strict` call
  `forbid_v1` on the ring before constructing the wrapper.
- `envelope::open_with_context` returns `OpenV2Error::Version(1)` for disallowed
  v1 items before checking tombstones or decrypting. `KeyRingPayloadDecryptor`
  never falls back to context-free `envelope::open`.

### 10.3 Authenticated Layer-2 `ZRE1` v2 markers and scope MACs

Layer-2 sealed records now set `FLAG_HAS_SCOPE_MAC` (`1 << 1`) in their header
flags (bound into AEAD AAD) and append a 32-byte HMAC-SHA256 tag computed with a
per-`(namespace_id, key_scope, key_gen, alg_id)` key derived once at key
insertion (`b"zr-seal-rec-mac-v1"`). Compaction and `SealingStateWrite` emit
81-byte authenticated `ZRE1` v2 markers (`magic(4) || ver=2(1) || ns(16) ||
scope(16) || key_gen(4) || record_id(8) || mac(32)`), signing
`(b"zr-seal-erased-v2", ns, scope, key_gen, record_id, extra_aad)` only when
`salts.resolve_salt(...) == SaltLookup::Erased`.

On open, unauthenticated 45-byte v1 `ZRE1` markers are rejected with
`SealOpenError::Authentication`, expected scopes are checked before
withholding, and scope MACs are verified before consulting `SaltResolver` so
forged markers and rewritten 43-byte frame header scopes fail authentication
rather than masquerading as erased or withheld records.

### 10.4 Layer-1 per-generation block-seal counter (`2^32` bound)

`MultiScopeKeyRing` maintains an atomic per-generation Layer-1 block-seal
counter defaulting to `DEFAULT_MAX_BLOCK_SEALS_PER_GEN` (`2^32` blocks, 64 TiB
at 16 KiB blocks) to stay within the NIST SP 800-38D random-nonce collision
bound. Once a generation hits the configured limit (`with_max_block_seals_per_gen`
/ `set_max_block_seals_per_gen`), `BlockSealer::seal_block` fails closed before
drawing entropy with `BlockSealError::SealLimitReached` until the scope key is
rotated.

### 10.5 `testing` feature gating for deterministic constructors

`CounterNonces::seeded_by`, `Sealed::seeded_by`, and
`MultiScopeKeyRing::with_entropy` (alongside `Sealed::new`) are compiled only
under `#[cfg(any(test, feature = "testing"))]`. Production builds therefore
construct nonce sources and rings solely from OS entropy
(`CounterNonces::seeded_by_os`, `Sealed::seeded_by_os`,
`Sealed::seeded_by_os_strict`, and `MultiScopeKeyRing::new`).
