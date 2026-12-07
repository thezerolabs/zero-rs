//! A command whose record breaks a limit of [`limits`], in a group of three
//! replicas: each primary refuses it in turn, builds its engine again from
//! its standby, and stays in the group, which keeps its quorum.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_cluster::{
    Boot, Config, DiskDone, DiskOp, Found, Message, OpenReader, Output, ReadPoint, Replica, Role,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, LogError, LogReader, Lsn,
    PartitionId, QueryCtx, RefusalCode, SnapshotCtx, TableId, TableSpec, limits,
};
use zr_wal::SuperblockState;
use zr_wal::batch::{batch_records, check_batch, decode_batch_header};

use zero_rs_engine::{Caller, Core, EngineConfig, Member, Outcome};

// ---- the application

const T: TableId = TableId(1);

/// Puts `n` records of `len` bytes into the table, from key `from` on.
#[derive(Clone, Debug, PartialEq)]
struct Fill {
    from: u32,
    n: u32,
    len: u32,
}

/// A table of records, and a count of the records put, as its state.
struct Bins {
    tables: Vec<TableSpec>,
}

impl Bins {
    fn new() -> Bins {
        Bins {
            tables: vec![TableSpec::records(T, "bins").point_only()],
        }
    }
}

impl App for Bins {
    type Command = Fill;
    type Query = ();
    type Fact = Fill;
    type Reply = ();
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Fill,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fill>,
    ) -> Result<(), ()> {
        facts.push(command.clone());
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &Fill, ctx: &mut ApplyCtx<'_>) {
        for i in fact.from..fact.from + fact.n {
            ctx.store
                .put(T, &i.to_be_bytes(), &vec![i as u8; fact.len as usize]);
            *state += 1;
        }
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn snapshot(&self, state: &u64, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.to_le_bytes());
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<u64, CodecError> {
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("a state of the wrong length"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    fn encode_fact(&self, fact: &Fill, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        for word in [fact.from, fact.n, fact.len] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fill>, CodecError> {
        let word = |i: usize| -> Result<u32, CodecError> {
            bytes
                .get(i * 4..i * 4 + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .ok_or_else(|| CodecError::new("a fact ends early"))
        };
        if bytes.len() != 12 {
            return Err(CodecError::new("a fact of the wrong length"));
        }
        Ok(DecodeOutcome::Value(Fill {
            from: word(0)?,
            n: word(1)?,
            len: word(2)?,
        }))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

/// A command whose record writes one entry more than a record may.
fn breaking() -> Fill {
    Fill {
        from: 1_000_000,
        n: limits::RECORD_ENTRIES as u32 + 1,
        len: 1,
    }
}

// ---- the group

const CLUSTER: u64 = 7;
const MS: u64 = 1_000_000;
const N: usize = 3;

/// Batches kept in memory, by first position, as one replica's store.
type Batches = Arc<Mutex<BTreeMap<u64, Bytes>>>;

/// Reads the batches of a store as far as they are written.
struct StoreReader(Batches);

impl LogReader for StoreReader {
    fn last(&self) -> Lsn {
        let batches = self.0.lock().unwrap();
        batches
            .values()
            .next_back()
            .and_then(|b| decode_batch_header(b).ok())
            .map_or(Lsn::ZERO, |h| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let batches = self.0.lock().unwrap().clone();
        let mut at = from;
        let mut count = 0;
        while count < max {
            let Some((&first, bytes)) = batches.range(..=at.0).next_back() else {
                break;
            };
            let h = check_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if h.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

type Out = Outcome<Bins>;

/// One replica, its disk, the member beside it, and its standby: a copy of
/// the partition fed by what the group committed, writing its tables into
/// the store it holds.
struct Node {
    replica: Replica,
    member: Member<Bins, u64>,
    batches: Batches,
    superblock: Option<SuperblockState>,
    pending: VecDeque<DiskOp>,
    standby: Core<Bins>,
    out: Vec<(u64, Out)>,
}

impl Node {
    fn disk(&mut self, op: DiskOp) -> DiskDone {
        let mut batches = self.batches.lock().unwrap();
        match op {
            DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
                batches.insert(first, frame);
                DiskDone::Done
            }
            DiskOp::Truncate { after } => {
                let _ = batches.split_off(&(after + 1));
                DiskDone::Done
            }
            DiskOp::Remove { first, last } => {
                batches.retain(|at, _| !(first..=last).contains(at));
                DiskDone::Done
            }
            DiskOp::Read { first } => DiskDone::Read(batches.get(&first).cloned()),
            DiskOp::Superblock(state) | DiskOp::SuperblockWithArea(state, _) => {
                self.superblock = Some(state);
                DiskDone::Done
            }
            DiskOp::Release { .. } => DiskDone::Done,
            DiskOp::SnapRead { .. } => DiskDone::Chunk {
                total: 0,
                bytes: Bytes::new(),
            },
            // Every batch held here can be read, so none is written over
            // one that cannot be.
            DiskOp::Overwrite { .. } | DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => {
                DiskDone::Refused
            }
        }
    }

    /// The standby applies what the group committed, as far as this
    /// replica knows.
    fn follow(&mut self) {
        let upto = self.replica.commit();
        let from = self.standby.applied().next();
        if from > upto {
            return;
        }
        let max = (upto.0 - from.0 + 1) as usize;
        let mut reader = StoreReader(self.batches.clone());
        let standby = &mut self.standby;
        reader
            .read(from, max, &mut |lsn, payload| {
                standby
                    .apply_record(lsn, payload)
                    .expect("the standby applies it");
                Ok(())
            })
            .expect("the log reads");
        // The engine, if this replica has one, is given what the standby
        // published.
        if let Some(version) = self.standby.publish_tables()
            && let Some(engine) = self.member.engine_mut()
        {
            engine.take_version(version);
        }
    }

    /// A copy of the standby to build an engine from, with the tables at
    /// its position.
    fn copy(&self) -> Core<Bins> {
        self.standby
            .duplicate()
            .expect("the standby is copied")
            .expect("the copy holds the tables at its position")
    }
}

struct Group {
    app: Arc<Bins>,
    now: u64,
    nodes: Vec<Node>,
    net: VecDeque<(usize, Message)>,
    /// Links that drop everything: `blocked[from][to]`.
    blocked: [[bool; N]; N],
    token: u64,
}

impl Group {
    fn new() -> Group {
        let app = Arc::new(Bins::new());
        let mut g = Group {
            app,
            now: 0,
            nodes: Vec::new(),
            net: VecDeque::new(),
            blocked: [[false; N]; N],
            token: 0,
        };
        for i in 0..N {
            let superblock = SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            };
            let boot = Boot {
                superblock: Some(superblock),
                area: None,
                batches: Vec::<Found>::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let cfg = Config::new(CLUSTER, 0, i as u16, N as u16, 100 + i as u64);
            let replica = Replica::new(cfg, boot, 0, &mut out).unwrap();
            let batches: Batches = Arc::default();
            let reader = batches.clone();
            let open: OpenReader =
                Arc::new(move || Ok(Box::new(StoreReader(reader.clone())) as Box<dyn LogReader>));
            let cfg = EngineConfig {
                state_table_bytes: 0,
                ..EngineConfig::default()
            };
            g.nodes.push(Node {
                replica,
                member: Member::new(cfg, ReadPoint::new(), open),
                batches,
                superblock: Some(superblock),
                pending: VecDeque::new(),
                standby: Core::new(Arc::clone(&g.app), 0, 1024, 1 << 20),
                out: Vec::new(),
            });
            g.carry_out(i, out);
        }
        g
    }

    /// Calls replica `i`, then its member, then carries out what they ask.
    fn call(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut Replica, &mut Member<Bins, u64>, u64, &mut Vec<Output>),
    ) {
        let now = self.now;
        let node = &mut self.nodes[i];
        let mut out = Vec::new();
        f(&mut node.replica, &mut node.member, now, &mut out);
        node.member
            .after(&mut node.replica, &mut out, &mut |_, _| {});
        while let Some(o) = node.member.next_outcome() {
            node.out.push(o);
        }
        self.carry_out(i, out);
    }

    fn carry_out(&mut self, i: usize, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send { to, message } => self.net.push_back((to as usize, message)),
                Output::Disk(op) => self.nodes[i].pending.push_back(op),
                _ => {}
            }
        }
    }

    /// Every message in flight delivered, every disk operation carried out,
    /// a millisecond passes, every replica's timers run, every standby
    /// follows, and each member that asks for a copy of its standby is
    /// given one.
    fn step(&mut self) {
        let messages: Vec<(usize, Message)> = self.net.drain(..).collect();
        for (to, m) in messages {
            if self.blocked[m.from as usize][to] {
                continue;
            }
            self.call(to, |r, _, now, out| r.receive(now, m, out));
        }
        for i in 0..N {
            for _ in 0..self.nodes[i].pending.len() {
                let Some(op) = self.nodes[i].pending.pop_front() else {
                    break;
                };
                let done = self.nodes[i].disk(op);
                self.call(i, |r, _, now, out| r.disk_done(now, done, out));
            }
        }
        self.now += MS;
        for i in 0..N {
            self.call(i, |r, m, now, out| {
                m.set_time(zr_core::Timestamp(now));
                r.tick(now, out);
            });
            self.nodes[i].follow();
            let node = &self.nodes[i];
            if let Some(head) = node.member.wants_core(&node.replica)
                && node.standby.applied() == head
            {
                let core = node.copy();
                let node = &mut self.nodes[i];
                node.member
                    .promote(&node.replica, core, ())
                    .expect("the engine is built");
            }
        }
    }

    fn primary(&self) -> Option<usize> {
        (0..N)
            .filter(|&i| self.nodes[i].replica.role() == Role::Primary)
            .max_by_key(|&i| self.nodes[i].replica.view())
    }

    /// Whether every replica agrees: one primary with its engine, every
    /// other replica its settled backup, the same view, the same log, every
    /// batch committed and applied by every standby.
    fn settled(&self) -> bool {
        let Some(p) = self.primary() else {
            return false;
        };
        let p = &self.nodes[p];
        let head = p.replica.head();
        p.member.engine().is_some_and(|e| e.can_accept())
            && self.nodes.iter().all(|n| {
                n.replica.settled()
                    && n.replica.view() == p.replica.view()
                    && n.replica.head() == head
                    && n.replica.commit() == head
                    && n.standby.applied() == head
            })
    }

    fn settle(&mut self) {
        for _ in 0..10_000 {
            if self.settled() {
                return;
            }
            self.step();
        }
        panic!("the group never settled");
    }

    /// Sends `command` to replica `i` and steps until it is answered.
    fn send(&mut self, i: usize, command: Fill) -> Out {
        self.token += 1;
        let token = self.token;
        self.call(i, |_, m, _, _| {
            m.command(token, &Caller::key(b"k"), None, command);
        });
        for _ in 0..10_000 {
            if let Some(at) = self.nodes[i].out.iter().position(|(t, _)| *t == token) {
                return self.nodes[i].out.remove(at).1;
            }
            self.step();
        }
        panic!("command {token} was never answered");
    }

    /// Cuts replica `i` off until the others choose another primary, then
    /// heals it and lets the group settle.
    fn move_primary_from(&mut self, i: usize) {
        for j in 0..N {
            if j != i {
                self.blocked[i][j] = true;
                self.blocked[j][i] = true;
            }
        }
        for _ in 0..10_000 {
            if self.primary().is_some_and(|p| p != i) {
                break;
            }
            self.step();
        }
        self.blocked = [[false; N]; N];
        self.settle();
    }
}

fn fill(from: u32) -> Fill {
    Fill { from, n: 4, len: 8 }
}

/// The same command, one entry over the limit, sent to each of the three
/// replicas while it is the primary: each refuses it `TooLarge`, naming
/// the limit and the count, logs nothing of it, builds its engine again
/// from its standby once, refuses the repeat at once from its ring, and
/// stays the primary of its view; the group keeps its quorum and commits
/// what comes next.
#[test]
fn a_broken_limit_is_refused_and_the_replica_stays() {
    let mut g = Group::new();
    g.settle();
    let mut primaries = Vec::new();
    for round in 0..N as u32 {
        let p = g.primary().expect("a primary");
        assert!(!primaries.contains(&p), "the primary moved");
        primaries.push(p);
        let view = g.nodes[p].replica.view();
        let head = g.nodes[p].replica.head();

        assert!(matches!(
            g.send(p, fill(round * 10)),
            Outcome::Accepted { .. }
        ));
        let out = g.send(p, breaking());
        let refusal = out.refusal().expect("refused");
        assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
        assert!(
            refusal.detail.contains("entries") && refusal.detail.contains("4097"),
            "{refusal:?}"
        );
        g.settle();
        assert_eq!(g.primary(), Some(p), "the replica stays the primary");
        assert_eq!(g.nodes[p].replica.view(), view);
        assert_eq!(
            g.nodes[p].replica.head(),
            head.next(),
            "only the good record was logged"
        );
        let stats = g.nodes[p].member.engine().unwrap().stats();
        assert_eq!((stats.limit_breaches, stats.limit_rebuilds), (1, 1));

        // The repeat is refused from the ring, with no second rebuild.
        let out = g.send(p, breaking());
        assert_eq!(out.refusal().map(|r| r.code), Some(RefusalCode::TooLarge));
        let stats = g.nodes[p].member.engine().unwrap().stats();
        assert_eq!(stats.limit_rebuilds, 1, "{stats:?}");

        // The group commits what comes next on every replica.
        assert!(matches!(
            g.send(p, fill(round * 10 + 5)),
            Outcome::Accepted { .. }
        ));
        g.settle();
        let expected = 8 * u64::from(round + 1);
        for n in &g.nodes {
            assert_eq!(*n.standby.state(), expected);
        }
        if round + 1 < N as u32 {
            g.move_primary_from(p);
        }
    }
}
