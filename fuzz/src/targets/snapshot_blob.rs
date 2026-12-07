//! `fuzz_snapshot_blob`: partition snapshots, [`zr_engine::Core`], and the
//! stores that keep what a partition writes besides its log: snapshots
//! ([`zr_store::FileSnapshotStore`]), blobs ([`zr_blob::FileBlobStore`]) and
//! views ([`zr_store::FileViewStore`]).
//!
//! Snapshots of the test ledger: arbitrary bytes, alone or framed with a
//! sound header and checksum, are restored. Whatever restores must snapshot
//! to bytes that restore to the same partition and snapshot the same again,
//! and must not restore under another partition or position, nor one byte
//! short. A partition built from records must match a model of it, down to
//! the bytes of its snapshot, and a copy restored from that snapshot must
//! take the next record as the partition does. So must a partition restored
//! from a sound snapshot written here from parts the input picks, which may
//! repeat, come out of order or pass the partition's limits.
//!
//! The stores, on a simulated disk: each is driven by operations from the
//! input and checked against a model after each, then dropped, perhaps
//! crashed, its files damaged, and opened again. When nothing done to the
//! files could have forged a checksum, a store holds what the model says,
//! or an earlier state its rules allow where a file was damaged, or reports
//! the damage. Whatever was done, nothing panics, opening allocates within a
//! bound of the bytes on disk, and a store that opens takes new work that
//! survives another restart.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use zr_base::crc32c;
use zr_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, MAX_BLOB_BYTES};
use zr_core::record::{RecordWriter, put_var};
use zr_core::{
    App, BlobPin, BlobRef, BlobStore, BlobWriteId, CodecCtx, IdemKey, Lsn, Position, SnapshotCtx,
    SnapshotStore, StoreError, Timestamp, ViewBatch, ViewStore,
};
use zr_engine::{Core, EngineError};
use zr_io::{Dir, SimClock, SimDisk};
use zr_store::{DEFAULT_MAX_SNAPSHOT_BYTES, FileSnapshotStore, FileViewStore, ViewConfig};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Fact, State};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// What restoring a snapshot may allocate, for each byte of input.
const RESTORE_ALLOCATIONS: Linear = Linear {
    base: 2_000,
    per_unit: 8,
};

/// What opening a store may allocate, for each byte of input and of the
/// store's files.
const STORE_ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 4,
};

const SNAPSHOT_MAGIC: [u8; 8] = *b"ZRSNAP\0\x02";

/// Two routing keys that differ and have the same hash, as in the tests of
/// the idempotency table.
const ONE: [u8; 8] = 0xc9d5_0fcf_987e_dbc1u64.to_le_bytes();
const TWO: [u8; 8] = 0x6849_f0ea_c080_7b28u64.to_le_bytes();

/// The routing keys the records built here are mostly sent with.
const KEYS: [&[u8]; 6] = [b"alice", b"bob", &ONE, &TWO, b"", b"tea"];

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 6 {
        0 => restore_bytes(&mut input, data.len()),
        1 => built_partition(&mut input),
        2 => snapshot_store(&mut input, data.len()),
        3 => blob_store(&mut input, data.len()),
        4 => view_store(&mut input, data.len()),
        _ => built_snapshot(&mut input),
    }
}

fn cut(bytes: &[u8], most: usize) -> &[u8] {
    &bytes[..bytes.len().min(most)]
}

// Partition snapshots.

type Partition = Core<Ledger>;

fn restore(
    partition: u32,
    entries: usize,
    idem_bytes: usize,
    lsn: Lsn,
    bytes: &[u8],
) -> Result<Partition, EngineError> {
    Core::restore(Arc::new(Ledger), partition, entries, idem_bytes, lsn, bytes)
}

fn snapshot(core: &Partition) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(core.snapshot(&mut out), "the ledger takes snapshots");
    out
}

/// Arbitrary bytes restored as a snapshot: as they are, or framed with the
/// first bytes of a snapshot and its checksum, so that they reach what
/// follows those.
fn restore_bytes(input: &mut Input<'_>, given: usize) {
    let how = input.byte();
    let partition = u32::from(input.byte() % 4);
    let lsn = Lsn(input.u64());
    let entries = input.below(16);
    let idem_bytes = input.below(4096);
    let choice = input.byte();
    let n = input.u64();
    let mut bytes = Vec::new();
    if how & 1 == 1 {
        bytes.extend_from_slice(&SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&partition.to_le_bytes());
        bytes.extend_from_slice(&lsn.0.to_le_bytes());
    }
    bytes.extend_from_slice(input.rest());
    if how & 2 == 2 {
        let crc = crc32c(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
    }
    let (restored, allocations) = counted(|| restore(partition, entries, idem_bytes, lsn, &bytes));
    RESTORE_ALLOCATIONS.check("restore allocations", allocations, given as u64);
    let Ok(mut core) = restored else {
        return;
    };
    assert_eq!(core.partition(), partition);
    assert_eq!(core.applied(), lsn);
    assert!(
        core.remembered() <= entries,
        "a restored partition remembers more commands than its table holds"
    );
    let once = round_trip(&core, entries, idem_bytes);
    let mut copy =
        restore(partition, entries, idem_bytes, lsn, &once).expect("checked by the round trip");
    // The next record, built for the state restored.
    let mut state = core.state().clone();
    let record = next_record(&mut state, choice, n);
    match lsn.0.checked_add(1) {
        Some(next) if next < u64::MAX => {
            core.apply_record(Lsn(next), &record)
                .expect("a record built for a restored partition applies");
            copy.apply_record(Lsn(next), &record)
                .expect("a record built for a restored partition applies to its copy");
            assert_eq!(
                core.state(),
                &state,
                "a record applies otherwise than built"
            );
            assert_eq!(
                snapshot(&core),
                snapshot(&copy),
                "a partition and its copy take the same record differently"
            );
            round_trip(&core, entries, idem_bytes);
        }
        _ => assert!(
            core.apply_record(Lsn(u64::MAX), &record).is_err(),
            "a record takes the last position there is"
        ),
    }
}

/// Snapshots `core`, restores the snapshot and snapshots the copy: the
/// copy must be the same partition and give the same bytes. The bytes must
/// not restore under another partition or position, nor one byte short.
fn round_trip(core: &Partition, entries: usize, idem_bytes: usize) -> Vec<u8> {
    let once = snapshot(core);
    let partition = core.partition();
    let lsn = core.applied();
    let copy = restore(partition, entries, idem_bytes, lsn, &once)
        .unwrap_or_else(|e| panic!("a snapshot taken does not restore: {e}"));
    assert_eq!(
        copy.state(),
        core.state(),
        "a snapshot restores another state"
    );
    assert_eq!(copy.applied(), lsn);
    assert_eq!(
        copy.remembered(),
        core.remembered(),
        "a snapshot restores other commands"
    );
    assert_eq!(
        copy.timers(),
        core.timers(),
        "a snapshot restores other timers"
    );
    assert_eq!(snapshot(&copy), once, "one partition, two snapshots");
    assert!(
        restore(partition ^ 1, entries, idem_bytes, lsn, &once).is_err(),
        "a snapshot restores as another partition's"
    );
    assert!(
        restore(partition, entries, idem_bytes, Lsn(lsn.0 ^ 1), &once).is_err(),
        "a snapshot restores at another position"
    );
    assert!(
        restore(partition, entries, idem_bytes, lsn, &once[..once.len() - 1]).is_err(),
        "a snapshot one byte short restores"
    );
    once
}

/// The timers a model of a partition holds: by id, when each is due, the
/// key it was set under and its note.
type TimerModel = BTreeMap<u64, (u64, Vec<u8>, Vec<u8>)>;

/// A fact for the account `key` that applies to `state` without overflow,
/// as every fact the ledger decides does, applied to `state` and `timers`
/// as the ledger applies it.
fn fact(
    state: &mut State,
    timers: &mut TimerModel,
    key: &[u8],
    choice: u8,
    n: u64,
    note: &[u8],
) -> Fact {
    let balance = state.balance(key);
    let fact = match choice % 6 {
        0 => Fact::Deposited(n.min(u64::MAX - balance)),
        1 => Fact::Withdrawn(n.min(balance)),
        2 => Fact::ReminderSet {
            id: n % 4,
            due: n >> 2,
            note: note.to_vec(),
        },
        4 if state.reminded < u64::MAX => Fact::Reminded {
            id: n,
            note: note.to_vec(),
        },
        5 => {
            let room = usize::try_from(u64::MAX - state.padded).unwrap_or(usize::MAX);
            Fact::Padded(cut(note, room).to_vec())
        }
        _ => Fact::ReminderForgotten { id: n % 4 },
    };
    match &fact {
        Fact::Deposited(amount) => *state.accounts.entry(key.to_vec()).or_insert(0) += amount,
        Fact::Withdrawn(amount) => *state.accounts.entry(key.to_vec()).or_insert(0) -= amount,
        Fact::ReminderSet { id, due, note } => {
            timers.insert(*id, (*due, key.to_vec(), note.clone()));
        }
        Fact::ReminderForgotten { id } => {
            timers.remove(id);
        }
        Fact::Reminded { note, .. } => {
            state.reminded += 1;
            state.last_note = note.clone();
        }
        Fact::Padded(bytes) => state.padded += bytes.len() as u64,
    }
    fact
}

fn encode_record(
    at: Timestamp,
    idem: Option<IdemKey>,
    timer: Option<u64>,
    key: &[u8],
    reply: &[u8],
    facts: &[Fact],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(&mut out, at, idem, timer, key, reply);
    let cctx = CodecCtx::new(
        0,
        key,
        Position {
            partition: 0,
            lsn: Lsn::ZERO,
        },
    );
    for fact in facts {
        writer.fact(|b| Ledger.encode_fact(fact, &cctx, b));
    }
    writer.finish();
    out
}

/// The record of a command for a restored state: two facts for one of its
/// accounts or another key, with an idempotency key or without. `state`
/// becomes the state the record leaves.
fn next_record(state: &mut State, choice: u8, n: u64) -> Vec<u8> {
    let key = match choice >> 6 {
        0 => state.accounts.keys().next().cloned().unwrap_or_default(),
        1 => state
            .accounts
            .keys()
            .next_back()
            .cloned()
            .unwrap_or_default(),
        2 => b"alice".to_vec(),
        _ => ONE.to_vec(),
    };
    let mut timers = TimerModel::new();
    let facts = [
        fact(state, &mut timers, &key, choice, n, b"tea"),
        fact(state, &mut timers, &key, choice >> 3, n >> 1, b"again"),
    ];
    let idem = (choice & 1 == 1).then_some(IdemKey(u128::from(n)));
    encode_record(Timestamp(n), idem, None, &key, b"ok", &facts)
}

/// What a partition built from records holds, kept apart from the engine.
struct Model {
    partition: u32,
    state: State,
    timers: TimerModel,
    /// The commands remembered, the one remembered longest first: the
    /// idempotency key, the routing key, the position and the reply.
    remembered: Vec<(u128, Vec<u8>, u64, Vec<u8>)>,
    entries: usize,
    idem_bytes: usize,
    applied: u64,
    at: u64,
}

impl Model {
    /// Remembers a command as the idempotency table promises to: under its
    /// idempotency key and its routing key, also beside another routing key
    /// of the same hash; never one that cannot fit; the one remembered
    /// longest forgotten first.
    fn remember(&mut self, idem: u128, key: &[u8], lsn: u64, reply: &[u8]) {
        if self.entries == 0 {
            return;
        }
        if let Some(at) = self
            .remembered
            .iter()
            .position(|(i, k, _, _)| *i == idem && k == key)
        {
            self.remembered.remove(at);
        }
        if key.len() + reply.len() > self.idem_bytes {
            return;
        }
        self.remembered
            .push((idem, key.to_vec(), lsn, reply.to_vec()));
        while self.remembered.len() > self.entries
            || self
                .remembered
                .iter()
                .map(|(_, k, _, r)| k.len() + r.len())
                .sum::<usize>()
                > self.idem_bytes
        {
            self.remembered.remove(0);
        }
    }

    /// The snapshot the partition must take, written here from the model.
    fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.extend_from_slice(&self.partition.to_le_bytes());
        out.extend_from_slice(&self.applied.to_le_bytes());
        out.extend_from_slice(&self.at.to_le_bytes());
        let mut app = Vec::new();
        let sctx = SnapshotCtx::new(
            self.partition,
            Position {
                partition: self.partition,
                lsn: Lsn(self.applied),
            },
        );
        assert!(
            Ledger.snapshot(&self.state, sctx, &mut app),
            "the ledger takes snapshots"
        );
        out.extend_from_slice(&(app.len() as u64).to_le_bytes());
        out.extend_from_slice(&app);
        put_var(&mut out, self.remembered.len() as u64);
        for (idem, key, lsn, reply) in &self.remembered {
            out.extend_from_slice(&idem.to_le_bytes());
            put_var(&mut out, key.len() as u64);
            out.extend_from_slice(key);
            out.extend_from_slice(&lsn.to_le_bytes());
            put_var(&mut out, reply.len() as u64);
            out.extend_from_slice(reply);
        }
        let mut timers: Vec<_> = self.timers.iter().collect();
        timers.sort_by_key(|(id, (due, _, _))| (*due, **id));
        put_var(&mut out, timers.len() as u64);
        for (id, (due, key, note)) in timers {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&due.to_le_bytes());
            put_var(&mut out, key.len() as u64);
            out.extend_from_slice(key);
            put_var(&mut out, note.len() as u64);
            out.extend_from_slice(note);
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }
}

/// A partition built from records, each checked against the model as it
/// applies, and records it must refuse; then its snapshot, which must be
/// the model's, and a copy restored from it that must take the next record
/// as the partition does.
fn built_partition(input: &mut Input<'_>) {
    let partition = u32::from(input.byte() % 4);
    let entries = input.below(8);
    let idem_bytes = input.below(256);
    let mut core = Core::new(Arc::new(Ledger), partition, entries, idem_bytes);
    let mut model = Model {
        partition,
        state: State::default(),
        timers: TimerModel::new(),
        remembered: Vec::new(),
        entries,
        idem_bytes,
        applied: 0,
        at: 0,
    };
    for _ in 0..input.byte() % 32 {
        let record = built_record(input, &mut model);
        let lsn = Lsn(model.applied + 1);
        if input.byte() % 8 == 7 {
            refused(&mut core, lsn);
        }
        core.apply_record(lsn, &record)
            .expect("a record built for the partition applies");
        model.applied = lsn.0;
        assert_eq!(core.applied(), lsn);
        assert_eq!(
            core.state(),
            &model.state,
            "a record applies otherwise than built"
        );
        assert_eq!(
            core.timers(),
            model.timers.len(),
            "the timers are not the model's"
        );
        assert_eq!(
            core.remembered(),
            model.remembered.len(),
            "the commands remembered are not the model's"
        );
    }
    let once = round_trip(&core, entries, idem_bytes);
    assert!(
        once == model.snapshot(),
        "the snapshot of a partition built from records is not its model's"
    );
    let mut copy = restore(partition, entries, idem_bytes, core.applied(), &once)
        .expect("checked by the round trip");
    let record = built_record(input, &mut model);
    let lsn = Lsn(model.applied + 1);
    core.apply_record(lsn, &record)
        .expect("a record built for the partition applies");
    copy.apply_record(lsn, &record)
        .expect("a record built for the partition applies to its copy");
    model.applied = lsn.0;
    let expected = model.snapshot();
    assert!(
        snapshot(&core) == expected,
        "the snapshot of a partition is not its model's after one more record"
    );
    assert!(
        snapshot(&copy) == expected,
        "a restored copy takes the next record otherwise than the partition"
    );
}

/// A record built from the input for the partition the model describes,
/// and applied to the model as the engine applies it: the timer that fired
/// goes first, then the facts, which may set it again, then the command is
/// remembered.
fn built_record(input: &mut Input<'_>, model: &mut Model) -> Vec<u8> {
    let flags = input.byte();
    let step = u64::from(input.u16());
    let pick = input.byte();
    let key = if pick < 192 {
        KEYS[usize::from(pick) % KEYS.len()].to_vec()
    } else {
        cut(input.piece(), 32).to_vec()
    };
    let idem = (flags & 1 == 1).then(|| IdemKey(u128::from(input.byte() % 8)));
    let timer = (flags & 2 == 2).then(|| u64::from(input.byte() % 4));
    let at = if flags & 4 == 4 {
        model.at.saturating_sub(step)
    } else {
        model.at.saturating_add(step)
    };
    let reply = cut(input.piece(), 64).to_vec();
    if let Some(id) = timer {
        model.timers.remove(&id);
    }
    let mut facts = Vec::new();
    for _ in 0..input.byte() % 5 {
        let choice = input.byte();
        let n = if choice & 0x80 == 0x80 {
            input.u64()
        } else {
            u64::from(input.u16())
        };
        let note = cut(input.piece(), 32);
        facts.push(fact(
            &mut model.state,
            &mut model.timers,
            &key,
            choice,
            n,
            note,
        ));
    }
    if let Some(IdemKey(idem)) = idem {
        model.remember(idem, &key, model.applied + 1, &reply);
    }
    model.at = model.at.max(at);
    encode_record(Timestamp(at), idem, timer, &key, &reply, &facts)
}

/// A sound snapshot written here from parts the input picks: a ledger
/// state, commands remembered and timers, at a position near the start or
/// at the end of the positions there are. The engine never writes such a
/// snapshot itself, but a store could hold one: the commands may repeat,
/// come out of order or pass the partition's limits, and the timers may
/// repeat. It must restore as the model of the partition says, and take
/// the next record as the model does.
fn built_snapshot(input: &mut Input<'_>) {
    let partition = u32::from(input.byte() % 4);
    let lsn = match input.byte() % 4 {
        0 => u64::MAX,
        1 => u64::MAX - 1,
        _ => u64::from(input.u16()),
    };
    let entries = input.below(8);
    let idem_bytes = input.below(256);
    let mut model = Model {
        partition,
        state: State::default(),
        timers: TimerModel::new(),
        remembered: Vec::new(),
        entries,
        idem_bytes,
        applied: lsn,
        at: input.u64(),
    };
    for _ in 0..input.byte() % 4 {
        let key = KEYS[input.below(KEYS.len())].to_vec();
        model.state.accounts.insert(key, input.u64());
    }
    model.state.reminded = input.u64();
    model.state.padded = input.u64();
    model.state.last_note = cut(input.piece(), 16).to_vec();
    let mut app = Vec::new();
    let sctx = SnapshotCtx::new(
        partition,
        Position {
            partition,
            lsn: Lsn(lsn),
        },
    );
    assert!(
        Ledger.snapshot(&model.state, sctx, &mut app),
        "the ledger takes snapshots"
    );
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&SNAPSHOT_MAGIC);
    bytes.extend_from_slice(&partition.to_le_bytes());
    bytes.extend_from_slice(&lsn.to_le_bytes());
    bytes.extend_from_slice(&model.at.to_le_bytes());
    bytes.extend_from_slice(&(app.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&app);
    // Commands remembered, at positions that repeat.
    let count = input.byte() % 8;
    put_var(&mut bytes, u64::from(count));
    for _ in 0..count {
        let idem = u128::from(input.byte() % 4);
        let key = KEYS[input.below(KEYS.len())];
        let at = u64::from(input.byte() % 4);
        let reply = cut(input.piece(), 64);
        bytes.extend_from_slice(&idem.to_le_bytes());
        put_var(&mut bytes, key.len() as u64);
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&at.to_le_bytes());
        put_var(&mut bytes, reply.len() as u64);
        bytes.extend_from_slice(reply);
        model.remember(idem, key, at, reply);
    }
    // Timers, by ids that repeat: the last of each counts.
    let count = input.byte() % 6;
    put_var(&mut bytes, u64::from(count));
    for _ in 0..count {
        let id = u64::from(input.byte() % 4);
        let due = u64::from(input.byte() % 8);
        let key = KEYS[input.below(KEYS.len())];
        let note = cut(input.piece(), 16);
        bytes.extend_from_slice(&id.to_le_bytes());
        bytes.extend_from_slice(&due.to_le_bytes());
        put_var(&mut bytes, key.len() as u64);
        bytes.extend_from_slice(key);
        put_var(&mut bytes, note.len() as u64);
        bytes.extend_from_slice(note);
        model.timers.insert(id, (due, key.to_vec(), note.to_vec()));
    }
    let crc = crc32c(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());
    let mut core = match restore(partition, entries, idem_bytes, Lsn(lsn), &bytes) {
        Ok(core) => core,
        Err(e) => {
            // No record takes the last position, so no snapshot is taken
            // there either.
            assert_eq!(lsn, u64::MAX, "a sound snapshot does not restore: {e}");
            return;
        }
    };
    assert!(
        snapshot(&core) == model.snapshot(),
        "a partition restored from a snapshot is not its model's"
    );
    round_trip(&core, entries, idem_bytes);
    if lsn >= u64::MAX - 1 {
        let record = encode_record(
            Timestamp(model.at),
            None,
            None,
            b"alice",
            b"",
            &[Fact::Deposited(0)],
        );
        assert!(
            core.apply_record(Lsn(lsn.wrapping_add(1)), &record)
                .is_err(),
            "a record takes the last position there is"
        );
        return;
    }
    let record = built_record(input, &mut model);
    core.apply_record(Lsn(lsn + 1), &record)
        .expect("a record built for a restored partition applies");
    model.applied = lsn + 1;
    assert!(
        snapshot(&core) == model.snapshot(),
        "a restored partition takes a record otherwise than its model"
    );
}

/// Records the partition must refuse, changing nothing: one at a position
/// other than the next, one with a fact the ledger cannot read, and one
/// cut short.
fn refused(core: &mut Partition, lsn: Lsn) {
    let before = snapshot(core);
    let mut bad = Vec::new();
    let mut writer = RecordWriter::begin(
        &mut bad,
        Timestamp(1),
        Some(IdemKey(1)),
        None,
        b"alice",
        b"no",
    );
    let cctx = CodecCtx::new(0, b"alice", Position { partition: 0, lsn });
    writer.fact(|b| Ledger.encode_fact(&Fact::Deposited(1), &cctx, b));
    writer.fact(|b| b.push(0));
    writer.finish();
    for wrong in [Lsn(lsn.0 - 1), Lsn(lsn.0 + 1)] {
        assert!(
            matches!(core.apply_record(wrong, &bad), Err(EngineError::Gap { .. })),
            "a record at {wrong:?} applies where {lsn:?} is next"
        );
    }
    assert!(
        matches!(
            core.apply_record(lsn, &bad),
            Err(EngineError::Record { .. })
        ),
        "a record with a fact the ledger cannot read applies"
    );
    assert!(
        core.apply_record(lsn, &bad[..bad.len() - 1]).is_err(),
        "a record cut short applies"
    );
    assert!(
        snapshot(core) == before,
        "a record refused changes the partition"
    );
}

// Damage to a store's files.

/// What damage did to a store's files.
struct Harm {
    /// Whether it could have forged a checksum: whether it wrote bytes of
    /// the input's choosing, or bytes the store wrote, somewhere else, or
    /// put a file of its own under a name the store reads.
    forged: bool,
    /// The files it changed, removed or put there, by directory and name.
    touched: BTreeSet<(String, String)>,
}

impl Harm {
    /// Whether the damage reached a file of this name.
    fn hit(&self, name: &str) -> bool {
        self.touched.iter().any(|(_, file)| file == name)
    }
}

/// Damages the files in `dirs` as the input says, up to four times: one
/// byte flipped, a run lost to zeros, a file cut short or removed, bytes of
/// the input's choosing written, or bytes copied within a file; or a file
/// of the input's put under one of the names `ignored`, which the store
/// must leave alone or tidy away, or under one of the names `owned`, which
/// it reads. Each name is given with the index of its directory in `dirs`.
fn harm(
    disk: &SimDisk,
    dirs: &[String],
    input: &mut Input<'_>,
    ignored: &[(usize, String)],
    owned: &[(usize, String)],
) -> Harm {
    let mut harm = Harm {
        forged: false,
        touched: BTreeSet::new(),
    };
    for _ in 0..input.byte() % 5 {
        let kind = input.byte() % 8;
        if kind >= 6 {
            let names = if kind == 6 { ignored } else { owned };
            if names.is_empty() {
                continue;
            }
            let (at, name) = &names[input.below(names.len())];
            plant(&*disk.dir(&dirs[*at]), name, input.piece());
            if kind == 7 {
                harm.forged = true;
                harm.touched.insert((dirs[*at].clone(), name.clone()));
            }
            continue;
        }
        let path = &dirs[input.below(dirs.len())];
        let dir = disk.dir(path);
        let mut names = dir.list().expect("a directory lists");
        if names.is_empty() {
            continue;
        }
        names.sort();
        let name = names.swap_remove(input.below(names.len()));
        harm.forged |= damage(disk, path, &name, kind, input);
        harm.touched.insert((path.clone(), name));
    }
    harm
}

/// Puts a new file under `name`, in place of any there, so that no other
/// name of the file there changes.
fn plant(dir: &dyn Dir, name: &str, content: &[u8]) {
    if dir.exists(name).expect("a directory looks") {
        dir.remove(name).expect("a file can be removed");
    }
    let mut file = dir.create(name).expect("a file can be made");
    if !content.is_empty() {
        file.write_at(0, content).expect("a file can be written");
    }
    file.sync().expect("a file can be synced");
    dir.sync().expect("a directory can be synced");
}

/// Damages one file as `kind` says. Returns whether the damage could have
/// forged a checksum.
fn damage(disk: &SimDisk, path: &str, name: &str, kind: u8, input: &mut Input<'_>) -> bool {
    let dir = disk.dir(path);
    let content = disk.read_file(path, name).unwrap_or_default();
    let len = content.len();
    let mut file = dir.open(name).expect("a listed file opens");
    match kind {
        // One byte flipped.
        0 => {
            if len > 0 {
                disk.corrupt(path, name, input.below(len) as u64, input.byte() | 1);
            }
            false
        }
        // A run of bytes lost to zeros.
        1 => {
            let at = input.below(len + 1);
            let end = (at + 1 + input.below(2048)).min(len);
            for (i, b) in content.iter().enumerate().take(end).skip(at) {
                if *b != 0 {
                    disk.corrupt(path, name, i as u64, *b);
                }
            }
            false
        }
        // The file cut short.
        2 => {
            file.set_len(input.below(len + 1) as u64)
                .expect("a file can be cut");
            file.sync().expect("a file can be synced");
            false
        }
        // The file gone.
        3 => {
            drop(file);
            dir.remove(name).expect("a listed file can be removed");
            dir.sync().expect("a directory can be synced");
            false
        }
        // Bytes of the input's choosing.
        4 => {
            let at = input.below(len + 1);
            file.write_at(at as u64, input.piece())
                .expect("a file can be written");
            file.sync().expect("a file can be synced");
            true
        }
        // Bytes the store wrote, copied from elsewhere in the file.
        _ => {
            let from = input.below(len + 1);
            let end = (from + input.below(1024)).min(len);
            let to = input.below(len + 1);
            file.write_at(to as u64, &content[from..end])
                .expect("a file can be written");
            file.sync().expect("a file can be synced");
            true
        }
    }
}

/// The bytes in the files of `dirs`.
fn stored(disk: &SimDisk, dirs: &[String]) -> usize {
    dirs.iter()
        .map(|path| {
            disk.dir(path)
                .list()
                .unwrap_or_default()
                .iter()
                .filter_map(|name| disk.read_file(path, name))
                .map(|content| content.len())
                .sum::<usize>()
        })
        .sum()
}

/// The position in the name of a snapshot file, as the store reads it.
fn snap_position(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("snap-")?.strip_suffix(".snap")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

// Snapshot stores.

/// Snapshots saved into a store, checked against a model of what it holds;
/// then the store damaged and opened again.
fn snapshot_store(input: &mut Input<'_>, given: usize) {
    let disk = SimDisk::new(u64::from(input.byte()), SimClock::new(0));
    let keep = 1 + input.below(3);
    let max = if input.bool() {
        input.below(4096) as u64
    } else {
        DEFAULT_MAX_SNAPSHOT_BYTES
    };
    let open = |disk: &SimDisk| -> Result<FileSnapshotStore, StoreError> {
        let mut store = FileSnapshotStore::open(disk.dir("snaps"), keep)?;
        store.set_max_bytes(max);
        Ok(store)
    };
    let mut store = open(&disk).expect("a new snapshot store opens");
    // The bytes last saved at each position, kept after the store lets
    // them go, for a crash may bring them back.
    let mut saved: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut held: BTreeSet<u64> = BTreeSet::new();
    for _ in 0..input.byte() % 12 {
        let newest = held.last().copied().unwrap_or(0);
        let lsn = match input.byte() % 4 {
            0 => newest,
            1 => u64::from(input.byte()),
            2 => newest.saturating_add(1 + input.below(4) as u64),
            _ => input.u64(),
        };
        let bytes = input.piece();
        let result = store.save(Lsn(lsn), bytes);
        if held.last().is_some_and(|&newest| lsn < newest) || bytes.len() as u64 > max {
            assert!(
                matches!(result, Err(StoreError::Invalid(_))),
                "a save behind the newest snapshot or over the limit is taken: {result:?}"
            );
            continue;
        }
        result.expect("a snapshot store takes a save");
        saved.insert(lsn, bytes.to_vec());
        held.insert(lsn);
        while held.len() > keep {
            held.pop_first();
        }
        assert_eq!(
            store.held(),
            held.iter().map(|&p| Lsn(p)).collect::<Vec<_>>(),
            "a snapshot store holds other positions than its model"
        );
        if input.bool() {
            let newest = held.last().copied().expect("one was saved");
            assert_eq!(
                store
                    .latest()
                    .expect("a sound snapshot store reads its newest"),
                Some((Lsn(newest), saved[&newest].clone())),
                "the newest snapshot is not the one saved last"
            );
        }
    }
    drop(store);
    if input.bool() {
        disk.crash();
    }
    let dirs = ["snaps".to_string()];
    let newest = held.last().copied().unwrap_or(0);
    let ignored: Vec<(usize, String)> = [
        "notes".to_string(),
        "snap-1.snap".to_string(),
        "snap-99999999999999999999.snap".to_string(),
        format!("snap-{newest:020}.tmp"),
        format!("snap-{:020}.tmp", newest.saturating_add(1)),
    ]
    .into_iter()
    .map(|name| (0, name))
    .collect();
    let owned: Vec<(usize, String)> = [newest, newest.saturating_add(1), u64::MAX]
        .iter()
        .map(|&p| (0, FileSnapshotStore::file_name(Lsn(p))))
        .collect();
    let harm = harm(&disk, &dirs, input, &ignored, &owned);
    let units = (given + stored(&disk, &dirs)) as u64;
    let ((intact, opened), allocations) = counted(|| {
        let intact = FileSnapshotStore::read_intact(&*disk.dir("snaps"));
        let opened = open(&disk).and_then(|mut store| {
            let latest = store.latest()?;
            Ok((store, latest))
        });
        (intact, opened)
    });
    STORE_ALLOCATIONS.check("snapshot store allocations", allocations, units);
    if !harm.forged {
        let intact = intact
            .as_ref()
            .expect("damage that forges nothing reads as damage, never as an error");
        for (p, bytes) in intact {
            assert_eq!(
                saved.get(&p.0),
                Some(bytes),
                "a snapshot reads back with bytes never saved at its position"
            );
        }
        for name in disk.dir("snaps").list().unwrap_or_default() {
            if let Some(p) = snap_position(&name)
                && !harm.hit(&name)
            {
                assert!(
                    intact.iter().any(|(q, _)| q.0 == p),
                    "a snapshot file nothing was done to does not read back"
                );
            }
        }
    }
    let (mut store, latest) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            assert!(
                harm.forged,
                "a snapshot store damaged without forgery fails to read: {e}"
            );
            return;
        }
    };
    if let Ok(intact) = &intact {
        assert_eq!(
            latest.as_ref(),
            intact.last(),
            "the newest snapshot is not the newest intact one"
        );
    }
    if harm.touched.is_empty() && !harm.forged {
        assert_eq!(
            latest,
            held.last().map(|&p| (Lsn(p), saved[&p].clone())),
            "an undamaged snapshot store reads another newest snapshot after a restart"
        );
    }
    match &latest {
        Some((p, _)) => assert_eq!(store.held().last(), Some(p)),
        None => assert!(store.held().is_empty()),
    }
    // It takes a save at its newest position or later, which survives
    // another restart.
    let q = latest
        .map_or(0, |(p, _)| p.0)
        .saturating_add(input.below(3) as u64);
    let payload = cut(input.piece(), usize::try_from(max).unwrap_or(usize::MAX)).to_vec();
    store
        .save(Lsn(q), &payload)
        .expect("an opened snapshot store takes a save at its newest position or later");
    let expected = Some((Lsn(q), payload));
    assert_eq!(store.latest().expect("a snapshot store reads"), expected);
    drop(store);
    if input.bool() {
        disk.crash();
    }
    let mut store = open(&disk).expect("a snapshot store opens again");
    assert_eq!(
        store.latest().expect("a snapshot store reads again"),
        expected,
        "a snapshot saved is not the newest after a restart"
    );
}

// Blob stores.

/// The tenants blobs are written for.
const TENANTS: [&[u8]; 3] = [b"", b"t1", b"t2"];

/// The most bytes one input writes to a blob store.
const BLOB_BUDGET: usize = 1 << 20;

/// The sizes of the writes a blob's content is given in, zero for all at
/// once: around the store's chunks of 65,536 bytes, and small.
const STEPS: [usize; 5] = [0, 65_535, 65_537, 1000, 3];

/// The sizes of the buffers blobs are read into.
const BUFFERS: [usize; 6] = [1, 100, 65_535, 65_536, 65_537, 1 << 18];

/// The partitions whose pinned positions are saved.
const PARTITIONS: [u32; 3] = [0, 1, u32::MAX];

/// A blob's name as the model files it.
type Name = ([u8; 32], u64);

fn name_of(blob: &BlobRef) -> Name {
    (blob.hash, blob.len)
}

fn blob_ref(name: &Name) -> BlobRef {
    BlobRef {
        hash: name.0,
        len: name.1,
    }
}

/// What the model knows of one blob.
struct Blob {
    /// The tenant it was first written for: the only one that may read it
    /// in a store that keeps tenants apart.
    tenant: usize,
    content: Vec<u8>,
    /// Whether it is kept for good.
    kept: bool,
    /// When it expires, while it is staged.
    staged: Option<u64>,
    /// Every expiry it has been staged with.
    history: BTreeSet<u64>,
}

/// What a blob store holds, kept apart from the store.
struct BlobModel {
    keyed: bool,
    blobs: BTreeMap<Name, Blob>,
    /// The writes in progress: their ids, tenants and contents so far.
    open: Vec<(BlobWriteId, usize, Vec<u8>)>,
    /// The blob each finished write gave its content to, by write id: the
    /// file of the write may be another name of the blob's.
    written: BTreeMap<u64, Name>,
    swept: u64,
    pinned: [u64; 3],
    budget: usize,
}

impl BlobModel {
    /// The blob that content written for `tenant` is, if it is known.
    fn find(&self, tenant: usize, content: &[u8]) -> Option<Name> {
        if self.keyed {
            self.blobs
                .iter()
                .find(|(_, blob)| blob.tenant == tenant && blob.content == content)
                .map(|(name, _)| *name)
        } else {
            let name = (Sha256::digest(content).into(), content.len() as u64);
            self.blobs.contains_key(&name).then_some(name)
        }
    }

    /// Checks the name the store gave content written for `tenant`: in a
    /// shared store the SHA-256 of the content; in one that keeps tenants
    /// apart, the name it gave the same content for the same tenant
    /// before, and never one it gave other content or another tenant.
    fn named(&self, tenant: usize, content: &[u8], name: &BlobRef) -> Name {
        assert_eq!(
            name.len,
            content.len() as u64,
            "a blob is named with another length"
        );
        if !self.keyed {
            let hash: [u8; 32] = Sha256::digest(content).into();
            assert_eq!(name.hash, hash, "a blob is not named by its SHA-256");
        } else if let Some(blob) = self.blobs.get(&name_of(name)) {
            assert!(
                blob.tenant == tenant && blob.content == content,
                "two blobs, one name"
            );
        } else {
            assert!(
                self.find(tenant, content).is_none(),
                "the same content for the same tenant, two names"
            );
        }
        name_of(name)
    }

    fn blob(&mut self, name: Name, tenant: usize, content: Vec<u8>) -> &mut Blob {
        self.blobs.entry(name).or_insert_with(|| Blob {
            tenant,
            content,
            kept: false,
            staged: None,
            history: BTreeSet::new(),
        })
    }

    /// The content the store must hold under `name` for `tenant`, if any.
    fn held_for(&self, name: &BlobRef, tenant: usize) -> Option<&[u8]> {
        let blob = self.blobs.get(&name_of(name))?;
        let admitted = !self.keyed || blob.tenant == tenant;
        (admitted && (blob.kept || blob.staged.is_some())).then_some(&blob.content[..])
    }

    /// The staged blobs and their expiries, in the order of their names.
    fn staged(&self) -> Vec<(Name, u64)> {
        self.blobs
            .iter()
            .filter_map(|(name, blob)| blob.staged.map(|expires| (*name, expires)))
            .collect()
    }
}

fn blob_config(input: &mut Input<'_>) -> BlobConfig {
    let how = input.byte();
    BlobConfig {
        max_blob: [64 << 20, 70_000, 1000][usize::from(how % 3)],
        max_open_writes: [64, 2][usize::from(how >> 2 & 1)],
        scope: if how >> 3 & 1 == 1 {
            BlobScope::TenantKeyed {
                secret: BlobSecret::new([7u8; 32]),
            }
        } else {
            BlobScope::Shared
        },
        max_staged: [65_536, 2, 1][usize::from(how >> 4) % 3],
        max_staged_bytes: [0, 100, 1 << 16, 1 << 20][usize::from(how >> 6)],
        ..BlobConfig::default()
    }
}

/// Blobs written, staged, pinned, swept and read in a store, checked
/// against a model of what it holds; then the store damaged and opened
/// again, every blob written again, and the store opened once more.
fn blob_store(input: &mut Input<'_>, given: usize) {
    let disk = SimDisk::new(u64::from(input.byte()), SimClock::new(0));
    let config = blob_config(input);
    let mut model = BlobModel {
        keyed: matches!(config.scope, BlobScope::TenantKeyed { .. }),
        blobs: BTreeMap::new(),
        open: Vec::new(),
        written: BTreeMap::new(),
        swept: 0,
        pinned: [0; 3],
        budget: BLOB_BUDGET,
    };
    let mut store =
        FileBlobStore::open(disk.dir("blobs"), config.clone()).expect("a new blob store opens");
    for _ in 0..input.byte() % 24 {
        blob_op(&mut store, &mut model, &config, input);
        check_staged(&store, &model);
        assert_eq!(
            store.open_writes(),
            model.open.len(),
            "a blob store counts other writes in progress than its model"
        );
    }
    assert_eq!(
        store.swept().expect("a blob store tells when it swept"),
        Timestamp(model.swept)
    );
    for (at, &partition) in PARTITIONS.iter().enumerate() {
        assert_eq!(
            store
                .pinned(partition)
                .expect("a blob store tells what it pinned"),
            Lsn(model.pinned[at])
        );
    }
    drop(store);
    let crashed = input.bool();
    if crashed {
        disk.crash();
    }

    let shards: BTreeSet<String> = model
        .blobs
        .keys()
        .map(|name| format!("blobs/{:02x}", name.0[0]))
        .collect();
    let dirs: Vec<String> = std::iter::once("blobs".to_string()).chain(shards).collect();
    let mut ignored: Vec<(usize, String)> = [
        "notes",
        "write-00000000000000000099.tmp",
        "swept.tmp",
        "pinned-0000000001.tmp",
        "staged-1-abc.blob",
    ]
    .iter()
    .map(|name| (0, name.to_string()))
    .collect();
    for at in 1..dirs.len() {
        ignored.push((at, "incoming.tmp".to_string()));
        ignored.push((at, "notes".to_string()));
    }
    let mut owned: Vec<(usize, String)> = vec![(0, "swept.time".to_string())];
    owned.extend(
        PARTITIONS
            .iter()
            .map(|p| (0, format!("pinned-{p:010}.lsn"))),
    );
    for name in model.blobs.keys() {
        let blob = blob_ref(name);
        let shard = format!("blobs/{:02x}", name.0[0]);
        let at = dirs
            .iter()
            .position(|dir| *dir == shard)
            .expect("each blob's directory is listed");
        owned.push((at, format!("{}-{}.blob", blob.hex(), blob.len)));
        owned.push((
            0,
            format!("staged-{:020}-{}-{}.blob", 500, blob.hex(), blob.len),
        ));
    }
    // Names of staged blobs never written, of any length: past the longest
    // blob there can be, or half or all of the lengths there are.
    for fill in [0xab, 0xcd] {
        let len = match input.byte() % 4 {
            0 => MAX_BLOB_BYTES + 1,
            1 => 1 << 63,
            2 => u64::MAX,
            _ => input.u64(),
        };
        let blob = BlobRef {
            hash: [fill; 32],
            len,
        };
        owned.push((
            0,
            format!("staged-{:020}-{}-{}.blob", 7, blob.hex(), blob.len),
        ));
    }
    let harm = harm(&disk, &dirs, input, &ignored, &owned);
    let units = (given + stored(&disk, &dirs)) as u64;
    let (opened, allocations) = counted(|| FileBlobStore::open(disk.dir("blobs"), config.clone()));
    STORE_ALLOCATIONS.check("blob store allocations", allocations, units);
    let swept_touched = harm.hit("swept.time");
    let mut swept_lost = false;
    let mut store = match opened {
        Ok(store) => store,
        Err(e) => {
            assert!(
                harm.forged || swept_touched,
                "a blob store damaged without forgery does not open: {e}"
            );
            // The record of the latest sweep was damaged: without it the
            // store opens, as if it had never swept.
            let root = disk.dir("blobs");
            let _ = root.remove("swept.time");
            root.sync().expect("a directory can be synced");
            swept_lost = true;
            match FileBlobStore::open(root, config.clone()) {
                Ok(store) => store,
                Err(e) => {
                    assert!(
                        harm.forged,
                        "a blob store does not open once its damaged record of sweeps is gone: {e}"
                    );
                    return;
                }
            }
        }
    };
    // The blobs damage reached: a file under one of their names, or the
    // file of the write that gave one its content.
    let reached: BTreeSet<Name> = model
        .blobs
        .keys()
        .copied()
        .filter(|name| {
            let hex = blob_ref(name).hex();
            harm.touched.iter().any(|(_, file)| {
                file.contains(&hex)
                    || write_id(file).is_some_and(|id| model.written.get(&id) == Some(name))
            })
        })
        .collect();

    let staged: BTreeMap<Name, u64> = store
        .staged_blobs()
        .iter()
        .map(|(blob, expires)| (name_of(blob), expires.0))
        .collect();
    let (count, bytes) = store.staged();
    assert_eq!(
        count,
        staged.len(),
        "a blob store counts its staged blobs wrong"
    );
    assert_eq!(
        u128::from(bytes),
        staged.keys().map(|name| u128::from(name.1)).sum::<u128>(),
        "a blob store counts the bytes of its staged blobs wrong"
    );
    for name in staged.keys() {
        assert!(
            harm.forged || model.blobs.contains_key(name),
            "a blob never written is staged after a restart"
        );
    }
    for (name, blob) in &model.blobs {
        let now = staged.get(name).copied();
        let hit = reached.contains(name);
        let earlier = now.is_none_or(|expires| blob.history.contains(&expires));
        if hit {
            assert!(
                harm.forged || earlier,
                "a damaged blob is staged with an expiry it never had"
            );
        } else if blob.kept {
            assert_eq!(now, None, "a blob kept for good is staged after a restart");
        } else if let Some(expires) = blob.staged {
            assert_eq!(
                now,
                Some(expires),
                "a staged blob is not staged as it was after a restart"
            );
        } else if crashed {
            // A sweep's removals are not made durable until the next change
            // that is, so a crash may bring a swept blob back.
            assert!(earlier, "a blob is staged with an expiry it never had");
        } else {
            assert_eq!(now, None, "a blob let go is staged after a restart");
        }
        let present = blob.kept || now.is_some();
        let other = (blob.tenant + 1) % TENANTS.len();
        if !hit {
            check_read(
                &store,
                &blob_ref(name),
                blob.tenant,
                present.then_some(&blob.content[..]),
                input,
            );
            let held = (present && !model.keyed).then_some(&blob.content[..]);
            check_read(&store, &blob_ref(name), other, held, input);
        } else if !harm.forged {
            damaged_read(&store, &blob_ref(name), blob.tenant, &blob.content, input);
        } else {
            let mut buf = [0u8; 100];
            let _ = store.contains_for(TENANTS[blob.tenant], &blob_ref(name));
            let _ = store.read_for(TENANTS[blob.tenant], &blob_ref(name), 0, &mut buf);
        }
    }
    let swept = store.swept().expect("a blob store tells when it swept").0;
    if swept_lost {
        assert_eq!(swept, 0);
    } else if !swept_touched {
        assert_eq!(swept, model.swept, "a blob store forgets when it swept");
    } else if !harm.forged {
        assert!(swept == model.swept || swept == 0);
    }
    for (at, &partition) in PARTITIONS.iter().enumerate() {
        let pinned = store
            .pinned(partition)
            .expect("a blob store tells what it pinned")
            .0;
        if !harm.hit(&format!("pinned-{partition:010}.lsn")) {
            assert_eq!(
                pinned, model.pinned[at],
                "a blob store forgets how far it pinned"
            );
        } else if !harm.forged {
            assert!(pinned == model.pinned[at] || pinned == 0);
        }
    }

    // Every blob written again is kept, whole, under the same name.
    let names: Vec<Name> = model.blobs.keys().copied().collect();
    for name in &names {
        let blob = model.blobs.get_mut(name).expect("listed");
        let id = store
            .begin_for(TENANTS[blob.tenant])
            .expect("a blob write begins");
        store
            .write(id, &blob.content)
            .expect("a blob is written again");
        let again = store.finish(id).expect("a blob written again is kept");
        assert_eq!(
            name_of(&again),
            *name,
            "the same content for the same tenant, another name"
        );
        blob.kept = true;
        if !(harm.forged && reached.contains(name)) {
            check_read(&store, &again, blob.tenant, Some(&blob.content), input);
        }
    }
    let fresh = cut(input.piece(), 1000).to_vec();
    let id = store.begin().expect("a blob write begins");
    store.write(id, &fresh).expect("a blob is written");
    let name = store.finish(id).expect("a blob is kept");
    let name = model.named(0, &fresh, &name);
    model.blob(name, 0, fresh).kept = true;
    drop(store);
    if input.bool() {
        disk.crash();
    }
    let mut store = FileBlobStore::open(disk.dir("blobs"), config.clone())
        .expect("a blob store opens again after it took writes");
    let staged = store.staged_blobs();
    for (name, blob) in &model.blobs {
        assert!(
            !staged.iter().any(|(b, _)| name_of(b) == *name),
            "a blob kept for good is staged after a restart"
        );
        if !(harm.forged && reached.contains(name)) {
            check_read(
                &store,
                &blob_ref(name),
                blob.tenant,
                Some(&blob.content),
                input,
            );
        }
    }
    if input.bool() {
        let due = staged.iter().filter(|(_, e)| e.0 < u64::MAX).count();
        assert_eq!(
            store
                .sweep(Timestamp(u64::MAX), usize::MAX)
                .expect("a blob store sweeps"),
            due
        );
        assert_eq!(store.staged().0, staged.len() - due);
    }
}

/// The id in the name of a write's file.
fn write_id(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("write-")?.strip_suffix(".tmp")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// One operation on a blob store, checked against the model.
fn blob_op(
    store: &mut FileBlobStore,
    model: &mut BlobModel,
    config: &BlobConfig,
    input: &mut Input<'_>,
) {
    match input.byte() % 10 {
        // A write begun, and something written.
        0 => {
            let tenant = input.below(TENANTS.len());
            let begun = store.begin_for(TENANTS[tenant]);
            if model.open.len() >= config.max_open_writes {
                assert!(
                    matches!(begun, Err(StoreError::Invalid(_))),
                    "a write begins past the limit: {begun:?}"
                );
                return;
            }
            let id = begun.expect("a blob write begins");
            model.open.push((id, tenant, Vec::new()));
            write_more(store, model, config, input, model.open.len() - 1);
        }
        // More written to a write in progress.
        1 => {
            if !model.open.is_empty() {
                let at = input.below(model.open.len());
                write_more(store, model, config, input, at);
            }
        }
        // A write finished, the blob kept for good.
        2 => finish(store, model, config, input, None),
        // A write finished as a staged blob.
        3 => {
            let expires = expiry(input);
            finish(store, model, config, input, Some(expires));
        }
        // Blobs pinned: each staged one kept for good.
        4 => {
            let names: Vec<BlobRef> = (0..input.byte() % 5)
                .map(|_| some_name(model, input))
                .collect();
            let mut expected = vec![BlobPin::Kept];
            for name in &names {
                expected.push(match model.blobs.get_mut(&name_of(name)) {
                    Some(blob) if blob.staged.is_some() => {
                        blob.staged = None;
                        blob.kept = true;
                        BlobPin::Pinned
                    }
                    Some(blob) if blob.kept => BlobPin::Kept,
                    _ => BlobPin::Missing,
                });
            }
            let mut found = vec![BlobPin::Kept];
            store.pin(&names, &mut found).expect("blobs are pinned");
            assert_eq!(found, expected, "pinning finds other blobs than the model");
        }
        // A sweep.
        5 => {
            let before = expiry(input);
            let most = [0, 1, 2, usize::MAX][usize::from(input.byte() % 4)];
            let mut due: Vec<(u64, Name)> = model
                .staged()
                .into_iter()
                .filter(|(_, expires)| *expires < before)
                .map(|(name, expires)| (expires, name))
                .collect();
            due.sort();
            due.truncate(most);
            if !due.is_empty() {
                model.swept = model.swept.max(before);
            }
            for (_, name) in &due {
                model.blobs.get_mut(name).expect("staged").staged = None;
            }
            assert_eq!(
                store
                    .sweep(Timestamp(before), most)
                    .expect("a blob store sweeps"),
                due.len(),
                "a sweep removes other blobs than the model"
            );
        }
        // A write abandoned.
        6 => {
            if model.open.is_empty() {
                store.abort(BlobWriteId(input.u64()));
            } else {
                let at = input.below(model.open.len());
                let (id, _, _) = model.open.remove(at);
                store.abort(id);
            }
        }
        // Every staged blob kept for good.
        7 => {
            let mut kept = 0;
            for blob in model.blobs.values_mut() {
                if blob.staged.take().is_some() {
                    blob.kept = true;
                    kept += 1;
                }
            }
            assert_eq!(
                store
                    .keep_staged()
                    .expect("a blob store keeps its staged blobs"),
                kept
            );
        }
        // How far a partition's blobs are pinned.
        8 => {
            let at = input.below(PARTITIONS.len());
            let upto = input.u64();
            store
                .save_pinned(PARTITIONS[at], Lsn(upto))
                .expect("a blob store saves how far it pinned");
            model.pinned[at] = upto;
            assert_eq!(
                store
                    .pinned(PARTITIONS[at])
                    .expect("a blob store tells what it pinned"),
                Lsn(upto)
            );
        }
        // A blob read and looked for.
        _ => {
            let name = some_name(model, input);
            let tenant = input.below(TENANTS.len());
            check_read(store, &name, tenant, model.held_for(&name, tenant), input);
        }
    }
}

/// When a staged blob expires, or a sweep removes those before.
fn expiry(input: &mut Input<'_>) -> u64 {
    match input.byte() % 4 {
        0 => u64::from(input.byte()),
        1 => 1000 + u64::from(input.byte()),
        2 => u64::MAX,
        _ => input.u64(),
    }
}

/// A name a blob here has, mostly, or one made up, which may still be one.
fn some_name(model: &BlobModel, input: &mut Input<'_>) -> BlobRef {
    let pick = input.byte();
    if pick < 200 && !model.blobs.is_empty() {
        let at = usize::from(pick) % model.blobs.len();
        return blob_ref(model.blobs.keys().nth(at).expect("in range"));
    }
    let content = input.piece();
    let len = if pick & 1 == 1 {
        input.u64()
    } else {
        content.len() as u64
    };
    BlobRef {
        hash: Sha256::digest(content).into(),
        len,
    }
}

/// Writes more to the write in progress `at`: a piece of the input
/// repeated, given to the store in writes of one of [`STEPS`]. A write
/// past the store's limit is refused, and abandons the blob.
fn write_more(
    store: &mut FileBlobStore,
    model: &mut BlobModel,
    config: &BlobConfig,
    input: &mut Input<'_>,
    at: usize,
) {
    let piece = input.piece();
    let repeat = [1, 2, 300, 2000][usize::from(input.byte() % 4)];
    let step = STEPS[input.below(STEPS.len())];
    let mut len = (piece.len() * repeat).min(model.budget);
    if step > 0 {
        // At most 64 writes at a time, so that small steps stay cheap.
        len = len.min(step * 64);
    }
    model.budget -= len;
    let data: Vec<u8> = piece.iter().copied().cycle().take(len).collect();
    let id = model.open[at].0;
    let pieces: Vec<&[u8]> = if step == 0 || data.is_empty() {
        vec![&data[..]]
    } else {
        data.chunks(step).collect()
    };
    for piece in pieces {
        let so_far = model.open[at].2.len() as u64;
        let result = store.write(id, piece);
        if piece.len() as u64 > config.max_blob - so_far.min(config.max_blob) {
            assert!(
                matches!(result, Err(StoreError::Invalid(_))),
                "a blob grows past the limit: {result:?}"
            );
            model.open.remove(at);
            assert!(
                matches!(store.write(id, b"x"), Err(StoreError::Invalid(_))),
                "a write refused for its size goes on"
            );
            return;
        }
        result.expect("a blob write takes bytes within the limit");
        model.open[at].2.extend_from_slice(piece);
    }
}

/// Finishes a write in progress: kept for good, or staged until `expires`.
fn finish(
    store: &mut FileBlobStore,
    model: &mut BlobModel,
    config: &BlobConfig,
    input: &mut Input<'_>,
    expires: Option<u64>,
) {
    let finished = |store: &mut FileBlobStore, id| match expires {
        None => store.finish(id),
        Some(expires) => store.finish_staged(id, Timestamp(expires)),
    };
    if model.open.is_empty() {
        let id = BlobWriteId(input.u64());
        let result = finished(store, id);
        assert!(
            matches!(result, Err(StoreError::Invalid(_))),
            "a write never begun finishes: {result:?}"
        );
        return;
    }
    let at = input.below(model.open.len());
    let (id, tenant, content) = model.open.remove(at);
    let known = model
        .find(tenant, &content)
        .map(|name| (model.blobs[&name].kept, model.blobs[&name].staged));
    let staged = model.staged();
    let staged_bytes: u64 = staged.iter().map(|(name, _)| name.1).sum();
    let result = finished(store, id);
    let Some(expires) = expires else {
        let name = model.named(tenant, &content, &result.expect("a blob write finishes"));
        model.written.insert(id.0, name);
        model.blob(name, tenant, content).kept = true;
        return;
    };
    if let Some((_, Some(before))) = known {
        // Staged already: it keeps the later expiry.
        let name = model.named(
            tenant,
            &content,
            &result.expect("a staged blob is staged again"),
        );
        model.written.insert(id.0, name);
        let blob = model.blobs.get_mut(&name).expect("known");
        let later = before.max(expires);
        blob.staged = Some(later);
        blob.history.insert(later);
        return;
    }
    let kept = known.is_some_and(|(kept, _)| kept);
    let room = config.max_staged_bytes - staged_bytes.min(config.max_staged_bytes);
    if !kept && (staged.len() >= config.max_staged || content.len() as u64 > room) {
        assert!(
            matches!(result, Err(StoreError::Full(_))),
            "a blob is staged past the limits: {result:?}"
        );
        return;
    }
    // A blob kept for good already stays so, and is not staged.
    let name = model.named(tenant, &content, &result.expect("a blob is staged"));
    model.written.insert(id.0, name);
    let blob = model.blob(name, tenant, content);
    if !kept {
        blob.staged = Some(expires);
        blob.history.insert(expires);
    }
}

/// Checks that the store's staged blobs are the model's.
fn check_staged(store: &FileBlobStore, model: &BlobModel) {
    let mut found: Vec<(Name, u64)> = store
        .staged_blobs()
        .iter()
        .map(|(blob, expires)| (name_of(blob), expires.0))
        .collect();
    found.sort();
    let expected = model.staged();
    assert_eq!(
        found, expected,
        "a blob store stages other blobs than its model"
    );
    let bytes = expected.iter().map(|(name, _)| name.1).sum();
    assert_eq!(store.staged(), (expected.len(), bytes));
}

/// Where a read starts in a blob of `len` bytes.
fn offset(input: &mut Input<'_>, len: u64) -> u64 {
    match input.byte() % 4 {
        0 => 0,
        1 => input.u64() % len.saturating_add(1),
        2 => len,
        _ => input.u64(),
    }
}

/// Reads `name` for `tenant` and checks what the store says against
/// `held`: the content it must hold, or `None` for a name it must not.
fn check_read(
    store: &FileBlobStore,
    name: &BlobRef,
    tenant: usize,
    held: Option<&[u8]>,
    input: &mut Input<'_>,
) {
    let tenant = TENANTS[tenant];
    let at = offset(input, name.len);
    let mut buf = vec![0u8; BUFFERS[input.below(BUFFERS.len())]];
    let contains = store.contains_for(tenant, name);
    let read = store.read_for(tenant, name, at, &mut buf);
    let Some(content) = held else {
        assert!(
            matches!(contains, Ok(false)),
            "a blob the store must not hold is held: {contains:?}"
        );
        assert!(
            matches!(read, Err(StoreError::NotFound)),
            "a blob the store must not hold reads: {read:?}"
        );
        return;
    };
    assert!(
        matches!(contains, Ok(true)),
        "a blob the store must hold is not held: {contains:?}"
    );
    let n = read.unwrap_or_else(|e| panic!("a blob the store must hold does not read: {e}"));
    same_read(content, at, &buf, n);
}

/// Reads a blob whose files were damaged, though nothing was forged: the
/// store may report the damage, or no longer have the blob, but what it
/// reads is the content.
fn damaged_read(
    store: &FileBlobStore,
    name: &BlobRef,
    tenant: usize,
    content: &[u8],
    input: &mut Input<'_>,
) {
    let tenant = TENANTS[tenant];
    let at = offset(input, name.len);
    let mut buf = vec![0u8; BUFFERS[input.below(BUFFERS.len())]];
    match store.contains_for(tenant, name) {
        Ok(_) | Err(StoreError::Corrupt(_)) => {}
        Err(e) => panic!("a damaged blob is looked for with an error that is not damage: {e}"),
    }
    match store.read_for(tenant, name, at, &mut buf) {
        Ok(n) => same_read(content, at, &buf, n),
        Err(StoreError::Corrupt(_) | StoreError::NotFound) => {}
        Err(e) => panic!("a damaged blob is read with an error that is not damage: {e}"),
    }
}

/// Checks that `n` bytes read into `buf` at `at` are the content's.
fn same_read(content: &[u8], at: u64, buf: &[u8], n: usize) {
    let start = usize::try_from(at)
        .ok()
        .filter(|&start| start < content.len());
    let want = start.map_or(0, |start| (content.len() - start).min(buf.len()));
    assert_eq!(n, want, "a read gives another number of bytes");
    if let Some(start) = start {
        assert!(
            buf[..n] == content[start..start + n],
            "a blob reads back with other bytes"
        );
    }
}

// View stores.

type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// What a view store holds, kept apart from the store.
#[derive(Default)]
struct ViewModel {
    entries: Entries,
    checkpoint: u64,
    generation: u64,
    /// The bytes of the records in the journal, each padded with zeros to
    /// the journal's write unit.
    journal: u64,
    /// The write unit of the store's directory, on which each record of the
    /// journal starts.
    unit: u64,
    /// Every state it has had, with its checkpoint.
    states: Vec<(Entries, u64)>,
}

impl ViewModel {
    fn live(&self) -> u64 {
        self.entries
            .iter()
            .map(|(key, value)| 8 + key.len() as u64 + value.len() as u64)
            .sum()
    }

    /// Commits a batch as the store promises to, and returns whether the
    /// store must take it.
    fn commit(&mut self, config: &ViewConfig, batch: &ViewBatch, checkpoint: u64) -> bool {
        if checkpoint < self.checkpoint {
            return false;
        }
        let mut size = 16u64;
        for (key, value) in &batch.puts {
            if key.len() > config.max_key_bytes || value.len() > config.max_value_bytes {
                return false;
            }
            size += 8 + key.len() as u64 + value.len() as u64;
        }
        for key in &batch.deletes {
            if key.len() > config.max_key_bytes {
                return false;
            }
            size += 4 + key.len() as u64;
        }
        if size > config.max_batch_bytes as u64 {
            return false;
        }
        if batch.is_empty() && checkpoint == self.checkpoint {
            return true;
        }
        let relative = u64::from(config.compact_ratio).saturating_mul(self.live());
        if self.journal > 0
            && self.journal >= config.compact_min_bytes.max(relative)
            && self.generation < u64::MAX
        {
            self.generation += 1;
            self.journal = 0;
        }
        self.journal += (16 + size).next_multiple_of(self.unit);
        for (key, value) in &batch.puts {
            self.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
        self.states.push((self.entries.clone(), checkpoint));
        true
    }
}

/// A batch of up to five puts and deletes, with keys of up to `most_key`
/// bytes and values of up to `most_value`.
fn view_batch(
    input: &mut Input<'_>,
    model: &ViewModel,
    most_key: usize,
    most_value: usize,
) -> ViewBatch {
    let mut batch = ViewBatch::new();
    for _ in 0..input.byte() % 6 {
        let delete = input.byte() % 3 == 2;
        let pick = input.byte();
        let key = if pick < 128 && !model.entries.is_empty() {
            let at = usize::from(pick) % model.entries.len();
            model.entries.keys().nth(at).expect("in range").clone()
        } else if pick < 200 {
            vec![b'a' + pick % 4]
        } else {
            cut(input.piece(), most_key).to_vec()
        };
        if delete {
            batch.delete(key);
        } else {
            batch.put(key, cut(input.piece(), most_value).to_vec());
        }
    }
    batch
}

/// Checks a view store against the model: its counts, every entry, a key
/// that may be missing, and a scan under a prefix stopped early, through
/// the store and through a reader.
fn check_view(store: &FileViewStore, model: &ViewModel, input: &mut Input<'_>) {
    assert_eq!(
        store.checkpoint(),
        Lsn(model.checkpoint),
        "another checkpoint"
    );
    assert_eq!(store.generation(), model.generation, "another generation");
    assert_eq!(
        store.journal_bytes(),
        model.journal,
        "another length of journal"
    );
    assert_eq!(
        store.len(),
        model.entries.len(),
        "another number of entries"
    );
    assert_eq!(store.live_bytes(), model.live(), "another size of entries");
    let reader = store.reader().expect("a file view store gives readers");
    assert_eq!(reader.checkpoint(), Lsn(model.checkpoint));
    let missing = cut(input.piece(), 70).to_vec();
    for key in model.entries.keys().chain(std::iter::once(&missing)) {
        let expected = model.entries.get(key);
        assert_eq!(
            store.get(key).expect("a view store reads").as_ref(),
            expected,
            "a view store holds another value"
        );
        assert_eq!(
            reader.get(key).expect("a view reader reads").as_ref(),
            expected,
            "a view reader holds another value"
        );
    }
    let prefix = cut(input.piece(), 3).to_vec();
    let most = usize::from(input.byte() % 8).max(1);
    let expected: Vec<(Vec<u8>, Vec<u8>)> = model
        .entries
        .range(prefix.clone()..)
        .take_while(|(key, _)| key.starts_with(&prefix))
        .take(most)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut got = Vec::new();
    store
        .scan(&prefix, &mut |key: &[u8], value: &[u8]| -> bool {
            got.push((key.to_vec(), value.to_vec()));
            got.len() < most
        })
        .expect("a view store scans");
    assert_eq!(got, expected, "a view store scans other entries");
    got.clear();
    reader
        .scan(&prefix, &mut |key: &[u8], value: &[u8]| -> bool {
            got.push((key.to_vec(), value.to_vec()));
            got.len() < most
        })
        .expect("a view reader scans");
    assert_eq!(got, expected, "a view reader scans other entries");
}

/// Everything a view store holds.
fn view_entries(store: &FileViewStore) -> Entries {
    let mut entries = Entries::new();
    store
        .scan(b"", &mut |key: &[u8], value: &[u8]| -> bool {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("a view store scans");
    entries
}

/// Batches committed to a view store and compactions, checked against a
/// model of what it holds; then the store damaged and opened again.
fn view_store(input: &mut Input<'_>, given: usize) {
    let disk = SimDisk::new(u64::from(input.byte()), SimClock::new(0));
    let config = ViewConfig {
        max_key_bytes: 64,
        max_value_bytes: 512,
        max_batch_bytes: 2048,
        compact_min_bytes: 64u64 << input.below(6),
        compact_ratio: input.below(4) as u32,
        ..ViewConfig::default()
    };
    let mut store =
        FileViewStore::open(disk.dir("view"), config.clone()).expect("a new view store opens");
    let mut model = ViewModel {
        states: vec![(Entries::new(), 0)],
        unit: disk.dir("view").write_unit() as u64,
        ..ViewModel::default()
    };
    for _ in 0..input.byte() % 16 {
        if input.byte() % 8 == 7 {
            store.compact().expect("a view store compacts");
            model.generation += 1;
            model.journal = 0;
        } else {
            let batch = view_batch(input, &model, 70, 600);
            let checkpoint = match input.byte() % 4 {
                0 => model.checkpoint,
                1 => model.checkpoint.saturating_add(1),
                2 => model.checkpoint.saturating_sub(1),
                _ => input.u64(),
            };
            let result = store.commit(&batch, Lsn(checkpoint));
            if model.commit(&config, &batch, checkpoint) {
                result.expect("a view store takes a batch within its limits");
            } else {
                assert!(
                    matches!(result, Err(StoreError::Invalid(_))),
                    "a view store takes a batch past its limits or behind its checkpoint: \
                     {result:?}"
                );
            }
        }
        check_view(&store, &model, input);
    }
    drop(store);
    if input.bool() {
        disk.crash();
    }
    let dirs = ["view".to_string()];
    let generation = model.generation;
    let ignored: Vec<(usize, String)> = [
        "notes".to_string(),
        "view-1.base".to_string(),
        "view-99999999999999999999.base".to_string(),
        format!("view-{generation:020}.base.tmp"),
        format!("view-{generation:020}.journal.tmp"),
        format!("view-{generation:020}.tmp"),
    ]
    .into_iter()
    .map(|name| (0, name))
    .collect();
    let mut owned = Vec::new();
    for g in [
        generation.saturating_sub(1),
        generation,
        generation.saturating_add(1),
        u64::MAX,
    ] {
        owned.push((0, format!("view-{g:020}.base")));
        owned.push((0, format!("view-{g:020}.journal")));
    }
    let harm = harm(&disk, &dirs, input, &ignored, &owned);
    let units = (given + stored(&disk, &dirs)) as u64;
    let (opened, allocations) = counted(|| FileViewStore::open(disk.dir("view"), config.clone()));
    STORE_ALLOCATIONS.check("view store allocations", allocations, units);
    let mut store = match opened {
        Ok(store) => store,
        Err(e) => {
            assert!(
                harm.forged || (!harm.touched.is_empty() && matches!(e, StoreError::Corrupt(_))),
                "a view store fails to open after damage that forged nothing, or none: {e}"
            );
            return;
        }
    };
    let found = (view_entries(&store), store.checkpoint().0);
    if harm.touched.is_empty() && !harm.forged {
        assert!(
            found.0 == model.entries && found.1 == model.checkpoint,
            "an undamaged view store holds another state after a restart"
        );
        assert_eq!(store.generation(), model.generation);
        assert_eq!(store.journal_bytes(), model.journal);
    } else if !harm.forged {
        assert!(
            model.states.contains(&found),
            "a damaged view store holds a state it never had"
        );
    }
    // From here on the model follows the state the store opened with.
    model.entries = found.0;
    model.checkpoint = found.1;
    model.generation = store.generation();
    model.journal = store.journal_bytes();
    check_view(&store, &model, input);
    // It takes a batch, which survives another restart. Only a forged
    // entry, past the limits, can make the batch too big.
    let batch = view_batch(input, &model, 32, 256);
    let checkpoint = model.checkpoint.saturating_add(input.below(3) as u64);
    let fits = model.commit(&config, &batch, checkpoint);
    let result = store.commit(&batch, Lsn(checkpoint));
    if fits {
        result.expect("an opened view store takes a batch");
    } else {
        assert!(harm.forged, "a batch within the limits is too big");
        assert!(
            matches!(result, Err(StoreError::Invalid(_))),
            "a view store takes a batch past its limits: {result:?}"
        );
    }
    if input.bool() && model.generation < u64::MAX {
        store.compact().expect("an opened view store compacts");
        model.generation += 1;
        model.journal = 0;
    }
    check_view(&store, &model, input);
    drop(store);
    if input.bool() {
        disk.crash();
    }
    let store = FileViewStore::open(disk.dir("view"), config)
        .expect("a view store opens again after a commit");
    check_view(&store, &model, input);
}

// Seeds.

/// The seeds: the snapshots of partitions built from the records of the
/// engine's tests, those records, and the operations of the stores' own
/// tests, with and without damage.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    restore_seeds(&mut seeds);
    partition_seeds(&mut seeds);
    built_snapshot_seeds(&mut seeds);
    snapshot_store_seeds(&mut seeds);
    blob_seeds(&mut seeds);
    view_seeds(&mut seeds);
    seeds
}

/// Records like those of the engine's tests: deposits, a withdrawal that
/// sets a reminder, the reminder firing and set again, and the two routing
/// keys with one hash under one idempotency key.
fn test_records() -> Vec<Vec<u8>> {
    vec![
        encode_record(
            Timestamp(100),
            Some(IdemKey(77)),
            None,
            b"alice",
            b"100",
            &[Fact::Deposited(100)],
        ),
        encode_record(
            Timestamp(200),
            None,
            None,
            b"bob",
            b"50",
            &[Fact::Deposited(50)],
        ),
        encode_record(
            Timestamp(300),
            Some(IdemKey(78)),
            None,
            b"alice",
            b"70",
            &[
                Fact::Withdrawn(30),
                Fact::ReminderSet {
                    id: 7,
                    due: 500,
                    note: b"tea".to_vec(),
                },
            ],
        ),
        encode_record(
            Timestamp(500),
            None,
            Some(7),
            b"alice",
            b"70",
            &[
                Fact::Reminded {
                    id: 7,
                    note: b"tea".to_vec(),
                },
                Fact::ReminderSet {
                    id: 7,
                    due: 1500,
                    note: b"once more".to_vec(),
                },
            ],
        ),
        encode_record(
            Timestamp(600),
            Some(IdemKey(5)),
            None,
            &ONE,
            b"1",
            &[Fact::Deposited(1)],
        ),
        encode_record(
            Timestamp(700),
            Some(IdemKey(5)),
            None,
            &TWO,
            b"2",
            &[Fact::Deposited(2), Fact::Padded(vec![0xab; 10])],
        ),
    ]
}

fn restore_seeds(seeds: &mut Vec<Vec<u8>>) {
    let mut built = Core::new(Arc::new(Ledger), 1, 16, 4096);
    for (at, record) in test_records().iter().enumerate() {
        built
            .apply_record(Lsn(at as u64 + 1), record)
            .expect("a test record applies");
    }
    let empty = Core::new(Arc::new(Ledger), 2, 16, 4096);
    for core in [&built, &empty] {
        let bytes = snapshot(core);
        let partition = core.partition() as u8;
        let lsn = core.applied().0;
        // As taken.
        seeds.push(
            Script::new()
                .byte(0)
                .byte(0)
                .byte(partition)
                .u64(lsn)
                .byte(4)
                .u16(200)
                .byte(0x41)
                .u64(25)
                .raw(&bytes)
                .build(),
        );
        // Without the first bytes and the checksum, which are put back.
        seeds.push(
            Script::new()
                .byte(0)
                .byte(3)
                .byte(partition)
                .u64(lsn)
                .byte(15)
                .u16(4000)
                .byte(0xc6)
                .u64(7)
                .raw(&bytes[20..bytes.len() - 4])
                .build(),
        );
    }
}

/// A record as [`built_record`] reads it, at time steps of 100: `key` picks
/// one of [`KEYS`], the high bits of `flags` the idempotency key, and the
/// timer that fired is 3. Each fact is a choice, a number and a note.
fn record_script(s: &mut Script, flags: u8, key: u8, reply: &[u8], facts: &[(u8, u64, &[u8])]) {
    s.byte(flags).u16(100).byte(key);
    if flags & 1 == 1 {
        s.byte(flags >> 4);
    }
    if flags & 2 == 2 {
        s.byte(3);
    }
    s.piece(reply).byte(facts.len() as u8);
    for &(choice, n, note) in facts {
        s.byte(choice);
        if choice & 0x80 == 0x80 {
            s.u64(n);
        } else {
            s.u16(n as u16);
        }
        s.piece(note);
    }
}

fn partition_seeds(seeds: &mut Vec<Vec<u8>>) {
    let mut s = Script::new();
    s.byte(1).byte(2).byte(5).byte(200).byte(6);
    // A deposit remembered, then records the partition must refuse.
    record_script(&mut s, 0x11, 0, b"100", &[(0, 100, b"")]);
    s.byte(7);
    // A deposit and a reminder, due at 500.
    record_script(&mut s, 0, 1, b"50", &[(0, 50, b""), (2, 2003, b"tea")]);
    s.byte(0);
    // The reminder fires.
    record_script(&mut s, 2, 1, b"50", &[(4, 3, b"tea")]);
    s.byte(0);
    // The two routing keys with one hash, under one idempotency key.
    record_script(&mut s, 0x21, 2, b"1", &[(0, 1, b"")]);
    s.byte(0);
    record_script(&mut s, 0x21, 3, b"2", &[(0, 2, b""), (5, 0, b"pad")]);
    s.byte(7);
    // Back in time, a withdrawal and a reminder due at the end of time.
    record_script(&mut s, 4, 0, b"70", &[(1, 30, b""), (0x80, u64::MAX, b"")]);
    s.byte(0);
    // The next record, after the snapshot.
    record_script(&mut s, 0x31, 5, b"5", &[(0, 5, b"")]);
    seeds.push(s.build());
    // Few commands remembered, in few bytes, and a forgotten reminder.
    let mut s = Script::new();
    s.byte(1).byte(0).byte(1).byte(8).byte(3);
    record_script(&mut s, 0x01, 0, b"12345", &[(0, 7, b"")]);
    s.byte(0);
    record_script(&mut s, 0x11, 1, b"1", &[(2, 9, b"note"), (3, 9, b"")]);
    s.byte(0);
    record_script(&mut s, 0x11, 0, b"", &[(5, 0, b"padding")]);
    s.byte(7);
    record_script(&mut s, 0x01, 0, b"again", &[]);
    seeds.push(s.build());
}

/// Snapshots as [`built_snapshot`] reads them: that of the partition the
/// engine's test records build, and that of an empty partition, each with
/// the next record.
fn built_snapshot_seeds(seeds: &mut Vec<Vec<u8>>) {
    let mut s = Script::new();
    s.byte(5).byte(1).byte(2).u16(6).byte(7).byte(200).u64(700);
    // Three accounts: alice, bob and a routing key that shares its hash with
    // another.
    s.byte(3).byte(0).u64(70).byte(1).u64(50).byte(2).u64(1);
    s.u64(1).u64(10).piece(b"tea");
    // Three commands remembered, and a fourth under the routing key that
    // shares a hash with one of them.
    s.byte(4);
    s.byte(1).byte(0).byte(1).piece(b"100");
    s.byte(2).byte(0).byte(3).piece(b"70");
    s.byte(3).byte(2).byte(1).piece(b"1");
    s.byte(3).byte(3).byte(2).piece(b"2");
    // The reminder set again.
    s.byte(1).byte(3).byte(5).byte(0).piece(b"once more");
    record_script(&mut s, 0x31, 5, b"5", &[(0, 5, b"")]);
    seeds.push(s.build());
    let mut s = Script::new();
    s.byte(5).byte(2).byte(2).u16(0).byte(1).byte(10).u64(0);
    s.byte(0).u64(0).u64(0).piece(b"").byte(0).byte(0);
    record_script(&mut s, 0x01, 0, b"12345", &[(0, 7, b"")]);
    seeds.push(s.build());
}

/// A save of `bytes` at a position given outright, and whether to read the
/// newest snapshot after it.
fn save_script(s: &mut Script, lsn: u64, bytes: &[u8], check: bool) {
    s.byte(3).u64(lsn).piece(bytes).byte(u8::from(check));
}

fn snapshot_store_seeds(seeds: &mut Vec<Vec<u8>>) {
    // The store's tests: saves at 10, at 9 behind it, at 10 again and
    // later, two kept; a crash; nothing damaged.
    let saves = |s: &mut Script| {
        s.byte(5).byte(1).byte(0).byte(6);
        save_script(s, 10, b"ten", true);
        s.byte(3).u64(9).piece(b"nine");
        save_script(s, 10, b"ten again", false);
        save_script(s, 15, b"fifteen", true);
        save_script(s, 20, &[7u8; 300], false);
        save_script(s, 30, b"thirty", true);
    };
    let mut s = Script::new();
    s.byte(2);
    saves(&mut s);
    s.byte(1).byte(0).byte(1).piece(b"after").byte(1);
    seeds.push(s.build());
    // The same, and the newest file damaged in one byte, the oldest
    // removed.
    let mut s = Script::new();
    s.byte(2);
    saves(&mut s);
    s.byte(0).byte(2);
    s.byte(0).byte(0).byte(1).byte(36).byte(0x10);
    s.byte(3).byte(0).byte(0);
    s.byte(0).piece(b"after").byte(0);
    seeds.push(s.build());
    // A limit of 100 bytes, one kept, and a file planted under a name the
    // store tidies away.
    let mut s = Script::new();
    s.byte(2).byte(9).byte(0).byte(1).u16(100).byte(3);
    save_script(&mut s, 1, b"one", false);
    s.byte(3).u64(2).piece(&[1u8; 101]);
    save_script(&mut s, 2, b"two", true);
    s.byte(0).byte(1).byte(6).byte(3).piece(b"left over");
    seeds.push(s.build());
}

/// A write begun for `tenant` with `piece` written, repeated as `repeat`
/// picks, in writes of the size `step` picks.
fn put_script(s: &mut Script, tenant: u8, piece: &[u8], repeat: u8, step: u8) {
    s.byte(0).byte(tenant).piece(piece).byte(repeat).byte(step);
}

fn blob_seeds(seeds: &mut Vec<Vec<u8>>) {
    // The store's tests in a shared store: blobs kept, staged, read across
    // chunks, pinned, swept and kept; a write left open; a crash.
    let session = |s: &mut Script, how: u8| {
        s.byte(3).byte(11).byte(how).byte(13);
        put_script(s, 0, b"abc", 0, 0);
        s.byte(2).byte(0);
        put_script(s, 1, &[0x5a; 200], 3, 1);
        s.byte(3).byte(1).byte(0).byte(0);
        put_script(s, 2, b"", 0, 0);
        s.byte(3).byte(0).byte(50).byte(0);
        s.byte(9).byte(1).byte(1).byte(1).u64(65_530).byte(5);
        s.byte(4).byte(2).byte(1).byte(1);
        s.byte(5).byte(1).byte(1).byte(3);
        s.byte(8).byte(1).u64(42);
        put_script(s, 0, &[1, 2, 3, 4, 5, 6, 7], 2, 4);
        s.byte(3).byte(2).byte(0);
        s.byte(7);
        put_script(s, 0, b"open", 0, 0);
        s.byte(9).byte(0).byte(0).byte(0).byte(0);
    };
    let mut s = Script::new();
    session(&mut s, 0xc0);
    s.byte(1);
    seeds.push(s.build());
    // The same with tenants kept apart.
    let mut s = Script::new();
    session(&mut s, 0xc8);
    s.byte(0);
    seeds.push(s.build());
    // Tight limits: one staged blob, of up to 1000 bytes, two writes at
    // once.
    let mut s = Script::new();
    s.byte(3).byte(2).byte(0xe0).byte(8);
    put_script(&mut s, 0, b"first", 0, 0);
    s.byte(3).byte(1).byte(0).byte(0);
    put_script(&mut s, 0, b"second", 0, 0);
    s.byte(3).byte(1).byte(0).byte(0);
    put_script(&mut s, 1, &[9u8; 100], 3, 3);
    put_script(&mut s, 1, b"x", 0, 0);
    s.byte(6).byte(0);
    s.byte(2).byte(0);
    s.byte(5).byte(2).byte(0);
    seeds.push(s.build());
    // Damage after a crash: a byte of a kept blob flipped, a staged one
    // removed.
    let mut s = Script::new();
    s.byte(3).byte(4).byte(0xc0).byte(4);
    put_script(&mut s, 0, b"kept", 0, 0);
    s.byte(2).byte(0);
    put_script(&mut s, 0, b"staged", 0, 0);
    s.byte(3).byte(1).byte(5).byte(0);
    s.byte(1).u64(0).u64(0);
    s.byte(2);
    s.byte(0).byte(1).byte(0).byte(60).byte(0x40);
    s.byte(3).byte(0).byte(0);
    seeds.push(s.build());
}

/// A batch of puts and deletes as [`view_batch`] reads it, at a checkpoint
/// one past the last, followed by what [`check_view`] reads.
fn batch_script(s: &mut Script, ops: &[(&[u8], Option<&[u8]>)]) {
    s.byte(0).byte(ops.len() as u8);
    for &(key, value) in ops {
        s.byte(if value.is_some() { 0 } else { 2 });
        s.byte(200).piece(key);
        if let Some(value) = value {
            s.piece(value);
        }
    }
    s.byte(1);
    s.piece(b"zz").piece(b"").byte(3);
}

fn view_seeds(seeds: &mut Vec<Vec<u8>>) {
    // The store's tests: puts, a delete, a compaction, a put of a value
    // too long, more after it; a crash.
    let session = |s: &mut Script| {
        s.byte(4).byte(3).byte(1).byte(1).byte(7);
        batch_script(s, &[(b"a", Some(b"1")), (b"b", Some(b"2"))]);
        batch_script(s, &[(b"c", Some(b"3")), (b"a", None)]);
        batch_script(s, &[(b"a", Some(b"1")), (b"b", Some(b"two"))]);
        s.byte(7).piece(b"a").piece(b"").byte(0);
        batch_script(s, &[(b"d", Some(&[4u8; 600]))]);
        batch_script(s, &[(b"d", Some(b"4")), (b"c", None)]);
        batch_script(s, &[(b"a", None)]);
    };
    let mut s = Script::new();
    session(&mut s);
    s.byte(1).byte(0);
    seeds.push(s.build());
    // The same, and the journal's last record damaged.
    let mut s = Script::new();
    session(&mut s);
    s.byte(0)
        .byte(1)
        .byte(0)
        .byte(0)
        .byte(1)
        .byte(70)
        .byte(0x80);
    seeds.push(s.build());
    // The journal removed, and a base file planted under an older name.
    let mut s = Script::new();
    session(&mut s);
    s.byte(1).byte(2).byte(3).byte(0).byte(1);
    s.byte(6).byte(1).piece(b"not a base");
    seeds.push(s.build());
}
