//! A small group of replicas over an in-memory network and store, driven
//! one step at a time, for scenarios that need exact control over who hears
//! what and what each disk holds.
//!
//! Each step delivers every message in flight, carries out every disk
//! operation given so far, moves the clock on by a millisecond and lets every
//! replica's timers run. An exchange does the first two while time stands
//! still. Every message goes through the codec, at [`VERSION`].

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{
    BatchState, Body, Boot, Config, DiskDone, DiskOp, Found, Message, Output, Replica, Role,
    Versions, check_replica_batch, decode_replica_batch_header,
};

/// The version of the peer protocol the replicas here speak: the newest a
/// release speaks.
pub const VERSION: u16 = Versions::RELEASED.highest();
use zr_core::{Lsn, Records, Refusal};
use zr_wal::SuperblockState;

/// The cluster every group belongs to.
pub const CLUSTER: u64 = 7;
/// A millisecond, in nanoseconds.
pub const MS: u64 = 1_000_000;

/// What one replica's disk holds, and the operations given to it and not
/// yet carried out.
#[derive(Debug, Default)]
pub struct Store {
    /// The superblock, if it can be trusted.
    pub superblock: Option<SuperblockState>,
    /// The superblock's opaque group area, when written.
    pub area: Option<Arc<[u8]>>,
    /// The batches, by first position.
    pub batches: BTreeMap<u64, Bytes>,
    /// Operations given and not yet carried out. A crash loses them.
    pub pending: VecDeque<DiskOp>,
    /// The `after` of every truncation that removed at least one batch.
    pub truncated: Vec<u64>,
    /// The `(first, last)` of every range removal carried out.
    pub removed: Vec<(u64, u64)>,
    /// While set, operations wait.
    pub paused: bool,
    /// Fail the next write or superblock write.
    pub fail_next: bool,
    /// The `upto` of every release carried out.
    pub released: Vec<u64>,
    /// The snapshots, by the position each was taken at.
    pub snapshots: BTreeMap<u64, Bytes>,
    /// How many snapshots it keeps, the newest, removing the rest each time
    /// one is saved or installed, as the file store does; `None` keeps them
    /// all.
    pub keep: Option<usize>,
    /// The snapshot last read for a peer, while `keep` is set. It can still
    /// be read once it is removed, until another is read, as the file store
    /// reads it through a file it keeps open.
    pub sending: Option<(u64, Bytes)>,
    /// The snapshot being received from a peer.
    pub received: Vec<u8>,
    /// Refuse the next snapshot installed, as a store whose check of it
    /// failed would.
    pub refuse_install: bool,
    /// While set, a snapshot's install at the front of the operations waits,
    /// and every operation given after it, as a store does whose install
    /// syncs and checks a large file: they are carried out in order.
    pub install_waits: bool,
    /// Report a run of neighbouring batches whose headers cannot be read as
    /// one batch, as a store does that keeps no record of where a batch
    /// starts but its header. Such a run may go on past the superblock's
    /// commit point. The last batch of the log is always reported by
    /// itself, since a report has no way to say where a run at the end of
    /// the log ends.
    pub runs_as_one: bool,
    /// The first position of every batch written over one that could not
    /// be read.
    pub written_over: Vec<u64>,
    /// The first position of every batch that was to be written over
    /// another and did not take its place: nothing was written.
    pub refused: Vec<u64>,
    /// The first position of a batch found without its header that the
    /// store cannot show to be one batch at its own first position, as a
    /// store that tells where a batch starts only by its header and the
    /// marks that copy it cannot where what it finds at the end of the log
    /// may hold more than one. While that batch is the last of the log and
    /// its header cannot be read, a start reports no superblock, and marks
    /// the one held as recovering before any step, so that no later start
    /// trusts it, once the end of the log is written over either.
    pub unshown: Option<u64>,
}

impl Store {
    /// What a replica finds when it starts.
    pub fn boot(&self) -> Boot {
        let mut batches: Vec<Found> = self
            .batches
            .iter()
            .map(|(&first, bytes)| match check_replica_batch(bytes) {
                Ok((h, marked)) => Found {
                    first,
                    header: Some(h),
                    intact: true,
                    marked,
                },
                Err(_) => match decode_replica_batch_header(bytes) {
                    Ok((h, marked)) => Found {
                        first,
                        header: Some(h),
                        intact: false,
                        marked,
                    },
                    Err(_) => Found {
                        first,
                        header: None,
                        intact: false,
                        marked: false,
                    },
                },
            })
            .collect();
        if self.runs_as_one {
            let last = batches.last().map(|b| b.first);
            let mut after_lost = false;
            batches.retain(|b| {
                let joins = after_lost && b.header.is_none() && Some(b.first) != last;
                after_lost = b.header.is_none();
                !joins
            });
        }
        let shown = self.unshown.is_none_or(|at| {
            batches
                .last()
                .is_none_or(|b| b.first != at || b.header.is_some())
        });
        let superblock = self.superblock.filter(|_| shown);
        Boot {
            superblock,
            area: superblock.and_then(|_| self.area.clone()),
            batches,
            repairs: true,
        }
    }

    /// Takes the batches from `first` on for one run that lost its headers
    /// and the marks between them: the store finds one batch at `first`,
    /// without a header and open at its end, and cannot show it to be one
    /// batch.
    pub fn lose_the_end_from(&mut self, first: u64) {
        self.damage_header(first);
        let _ = self.batches.split_off(&(first + 1));
        self.unshown = Some(first);
    }

    /// Whether the next operation given can be carried out now.
    fn ready(&self) -> bool {
        match self.pending.front() {
            None => false,
            Some(DiskOp::SnapInstall { .. }) => !self.install_waits,
            Some(_) => true,
        }
    }

    fn complete(&mut self) -> Option<DiskDone> {
        if !self.ready() {
            return None;
        }
        let op = self.pending.pop_front()?;
        let writes = !matches!(op, DiskOp::Read { .. } | DiskOp::SnapRead { .. });
        if writes && self.fail_next {
            self.fail_next = false;
            return Some(DiskDone::Failed);
        }
        Some(match op {
            DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
                self.batches.insert(first, frame);
                DiskDone::Done
            }
            DiskOp::Overwrite { first, frame } => {
                // Where no batch starts there, as after an install that kept
                // the part after its base of a batch across it, the store
                // cannot tell what is there, and fails as the file store
                // does. The batch after it, if one follows, must start
                // right after its last position: otherwise the batch that
                // was there held other positions.
                if !self.batches.contains_key(&first) {
                    return Some(DiskDone::Failed);
                }
                let (h, _) = decode_replica_batch_header(&frame).expect("a batch");
                assert_eq!(h.first.0, first);
                let next = self.batches.range(first + 1..).next().map(|(&at, _)| at);
                let fits = next.is_none_or(|at| at == h.last().0 + 1);
                if fits {
                    self.batches.insert(first, frame);
                    self.written_over.push(first);
                    DiskDone::Done
                } else {
                    self.refused.push(first);
                    DiskDone::Refused
                }
            }
            DiskOp::Truncate { after } => {
                let removed = self.batches.split_off(&(after + 1));
                if !removed.is_empty() {
                    self.truncated.push(after);
                }
                DiskDone::Done
            }
            DiskOp::Remove { first, last } => {
                self.removed.push((first, last));
                self.batches.retain(|at, _| !(first..=last).contains(at));
                DiskDone::Done
            }
            DiskOp::Read { first } => DiskDone::Read(self.batches.get(&first).cloned()),
            DiskOp::Superblock(state) => {
                self.superblock = Some(state);
                DiskDone::Done
            }
            DiskOp::SuperblockWithArea(state, area) => {
                self.superblock = Some(state);
                self.area = Some(area);
                DiskDone::Done
            }
            DiskOp::Release { upto } => {
                self.batches = self.batches.split_off(&(upto + 1));
                self.released.push(upto);
                DiskDone::Done
            }
            DiskOp::SnapRead { lsn, offset, len } => {
                let open = match self.snapshots.get(&lsn) {
                    Some(s) => Some(s.clone()),
                    None => self
                        .sending
                        .as_ref()
                        .filter(|(at, _)| *at == lsn)
                        .map(|(_, s)| s.clone()),
                };
                match open {
                    None => DiskDone::Chunk {
                        total: 0,
                        bytes: Bytes::new(),
                    },
                    Some(s) => {
                        let at = (offset as usize).min(s.len());
                        let end = (at + len).min(s.len());
                        let bytes = s.slice(at..end);
                        let total = s.len() as u64;
                        if self.keep.is_some() {
                            self.sending = Some((lsn, s));
                        }
                        DiskDone::Chunk { total, bytes }
                    }
                }
            }
            DiskOp::SnapWrite { offset, bytes } => {
                if offset == 0 {
                    self.received.clear();
                }
                let end = offset as usize + bytes.len();
                if self.received.len() < end {
                    self.received.resize(end, 0);
                }
                self.received[offset as usize..end].copy_from_slice(&bytes);
                DiskDone::Done
            }
            DiskOp::SnapInstall { lsn, len } => {
                let whole = std::mem::take(&mut self.received);
                if std::mem::take(&mut self.refuse_install) || whole.len() as u64 != len {
                    DiskDone::Refused
                } else {
                    self.snapshots.insert(lsn, Bytes::from(whole));
                    self.prune();
                    DiskDone::Done
                }
            }
        })
    }

    /// Keeps `bytes` as the snapshot taken at `lsn`, as a standby that
    /// saved one would.
    pub fn save_snapshot(&mut self, lsn: u64, bytes: &[u8]) {
        self.snapshots.insert(lsn, Bytes::copy_from_slice(bytes));
        self.prune();
    }

    /// Removes the snapshots beyond the newest `keep`.
    fn prune(&mut self) {
        let Some(keep) = self.keep else {
            return;
        };
        while self.snapshots.len() > keep {
            self.snapshots.pop_first();
        }
    }

    /// Flips a bit in the last byte of the batch that starts at `first`: its
    /// body no longer passes its checksum.
    pub fn damage_body(&mut self, first: u64) {
        let mut b = self.batches[&first].to_vec();
        let at = b.len() - 1;
        b[at] ^= 0x40;
        self.batches.insert(first, Bytes::from(b));
    }

    /// Flips a bit in the header of the batch that starts at `first`: its
    /// header can no longer be read.
    pub fn damage_header(&mut self, first: u64) {
        let mut b = self.batches[&first].to_vec();
        b[10] ^= 0x01;
        self.batches.insert(first, Bytes::from(b));
    }
}

/// One replica: the running state machine, if it is up, and its disk.
#[derive(Debug, Default)]
pub struct Node {
    /// The replica, while it is up.
    pub replica: Option<Replica>,
    /// Its disk.
    pub store: Store,
    /// Every view and role it reported.
    pub roles: Vec<(u64, Role)>,
    /// Every read it answered or refused.
    pub reads: Vec<(u64, Result<Lsn, Refusal>)>,
    /// Every snapshot it reported installed.
    pub installed: Vec<Lsn>,
}

/// A group of replicas and the network between them.
pub struct Group {
    /// The time.
    pub now: u64,
    /// The replicas.
    pub nodes: Vec<Node>,
    /// Messages in flight: to whom, encoded.
    net: VecDeque<(u16, Bytes)>,
    /// Links that drop everything: `blocked[from][to]`.
    pub blocked: Vec<Vec<bool>>,
    /// Every message sent while `recording` is set: from, to, the message,
    /// and the role its sender last reported before sending it.
    pub sent: Vec<(u16, u16, Message, Option<Role>)>,
    /// Whether to keep every message sent.
    pub recording: bool,
    /// How many of the next chunks of snapshots sent have a bit flipped on
    /// their way, their checksum left as it was.
    pub damage_chunks: usize,
    /// How many of the next chunks of snapshots sent are lost on their way,
    /// as a full queue drops them.
    pub drop_chunks: usize,
    seed: u64,
    tune: Box<dyn Fn(&mut Config)>,
}

fn usual(_: &mut Config) {}

impl Group {
    /// A group of `n` replicas whose superblocks are formatted, all started.
    pub fn new(n: u16, seed: u64) -> Group {
        Group::tuned(n, seed, usual)
    }

    /// The same, with each configuration changed by `tune`.
    pub fn tuned(n: u16, seed: u64, tune: impl Fn(&mut Config) + 'static) -> Group {
        let mut g = Group {
            now: 0,
            nodes: (0..n).map(|_| Node::default()).collect(),
            net: VecDeque::new(),
            blocked: vec![vec![false; n as usize]; n as usize],
            sent: Vec::new(),
            recording: false,
            damage_chunks: 0,
            drop_chunks: 0,
            seed,
            tune: Box::new(tune),
        };
        for i in 0..n as usize {
            g.nodes[i].store.superblock = Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            });
            g.start(i);
        }
        g
    }

    /// The configuration of replica `i`.
    pub fn config(&self, i: usize) -> Config {
        let n = self.nodes.len() as u16;
        let mut c = Config::new(CLUSTER, 0, i as u16, n, self.seed * 100 + i as u64);
        (self.tune)(&mut c);
        c
    }

    /// Starts replica `i` from its disk.
    pub fn start(&mut self, i: usize) {
        self.try_start(i).expect("the replica starts");
    }

    /// Starts replica `i` from its disk, if it can.
    pub fn try_start(&mut self, i: usize) -> Result<(), zero_rs_cluster::BootError> {
        let store = &mut self.nodes[i].store;
        let boot = store.boot();
        store.pending.clear();
        // A start that withholds a superblock it could trust marks it as
        // recovering first, as the segment store does: it then says only
        // where the log starts.
        if boot.superblock.is_none()
            && let Some(sb) = store.superblock.filter(|sb| !sb.recovering)
        {
            store.superblock = Some(SuperblockState {
                cluster_id: sb.cluster_id,
                partition: sb.partition,
                commit_lsn: sb.base,
                commit_chain_hash: sb.base_chain_hash,
                base: sb.base,
                base_chain_hash: sb.base_chain_hash,
                recovering: true,
                ..SuperblockState::default()
            });
        }
        let mut out = Vec::new();
        let r = Replica::new(self.config(i), boot, self.now, &mut out)?;
        self.nodes[i].replica = Some(r);
        self.handle(i, out);
        Ok(())
    }

    /// Stops replica `i` at once: what its disk had not carried out is lost.
    pub fn crash(&mut self, i: usize) {
        self.nodes[i].replica = None;
        self.nodes[i].store.pending.clear();
    }

    /// Cuts or heals both directions between `a` and `b`.
    pub fn cut(&mut self, a: usize, b: usize, cut: bool) {
        self.blocked[a][b] = cut;
        self.blocked[b][a] = cut;
    }

    /// Cuts or heals every link of `a`.
    pub fn isolate(&mut self, a: usize, cut: bool) {
        for b in 0..self.nodes.len() {
            if b != a {
                self.cut(a, b, cut);
            }
        }
    }

    /// The replica `i`, which must be up.
    pub fn replica(&self, i: usize) -> &Replica {
        self.nodes[i].replica.as_ref().expect("the replica is up")
    }

    /// Calls replica `i`, if it is up, with the time and a list for what it
    /// asks for, which is then carried out.
    pub fn call(&mut self, i: usize, f: impl FnOnce(&mut Replica, u64, &mut Vec<Output>)) {
        self.with(i, f);
    }

    fn with(&mut self, i: usize, f: impl FnOnce(&mut Replica, u64, &mut Vec<Output>)) {
        let now = self.now;
        let mut out = Vec::new();
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return;
        };
        f(r, now, &mut out);
        self.handle(i, out);
    }

    fn handle(&mut self, i: usize, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send { to, mut message } => {
                    assert_ne!(to as usize, i, "a replica sends to itself");
                    if let Body::InstallSnap { chunk, .. } = &message.body
                        && !chunk.is_empty()
                        && self.drop_chunks > 0
                    {
                        self.drop_chunks -= 1;
                        continue;
                    }
                    if let Body::InstallSnap { chunk, .. } = &mut message.body
                        && !chunk.is_empty()
                        && self.damage_chunks > 0
                    {
                        self.damage_chunks -= 1;
                        let mut bytes = chunk.to_vec();
                        bytes[0] ^= 0x10;
                        *chunk = Bytes::from(bytes);
                    }
                    let mut buf = Vec::new();
                    message
                        .encode_at(VERSION, &mut buf)
                        .expect("a release knows the version it speaks");
                    if self.recording {
                        let role = self.nodes[i].roles.last().map(|r| r.1);
                        self.sent.push((i as u16, to, message, role));
                    }
                    self.net.push_back((to, Bytes::from(buf)));
                }
                Output::Disk(op) => self.nodes[i].store.pending.push_back(op),
                Output::Committed { .. } => {}
                Output::ReadReady { id, lsn } => self.nodes[i].reads.push((id, Ok(lsn))),
                Output::ReadFailed { id, refusal } => self.nodes[i].reads.push((id, Err(refusal))),
                Output::Role {
                    epoch: _,
                    view,
                    role,
                } => self.nodes[i].roles.push((view, role)),
                Output::Members { .. }
                | Output::Proposed { .. }
                | Output::HandOut { .. }
                | Output::Retired { .. } => {}
                Output::Installed { lsn } => self.nodes[i].installed.push(lsn),
            }
        }
    }

    /// One step: every message in flight delivered, every disk operation
    /// carried out, a millisecond passes, and every replica's timers run.
    pub fn step(&mut self) {
        self.exchange();
        self.now += MS;
        for i in 0..self.nodes.len() {
            self.with(i, |r, now, out| r.tick(now, out));
        }
    }

    /// Delivers every message in flight and carries out every disk
    /// operation, as a step does, while time stands still: no replica's
    /// timers run. Returns whether there was anything to deliver or carry
    /// out.
    pub fn exchange(&mut self) -> bool {
        let busy = !self.net.is_empty()
            || self
                .nodes
                .iter()
                .any(|n| n.replica.is_some() && !n.store.paused && n.store.ready());
        let msgs: Vec<(u16, Bytes)> = self.net.drain(..).collect();
        for (to, bytes) in msgs {
            let m = Message::decode_at(VERSION, &bytes).expect("a message reads back");
            if self.blocked[m.from as usize][to as usize] {
                continue;
            }
            self.with(to as usize, |r, now, out| r.receive(now, m, out));
        }
        for i in 0..self.nodes.len() {
            let count = self.nodes[i].store.pending.len();
            for _ in 0..count {
                if self.nodes[i].store.paused || self.nodes[i].replica.is_none() {
                    break;
                }
                let Some(done) = self.nodes[i].store.complete() else {
                    break;
                };
                self.with(i, |r, now, out| r.disk_done(now, done, out));
            }
        }
        busy
    }

    /// Steps until `done` holds, at most `limit` times. Returns whether it
    /// held.
    pub fn run_until(&mut self, limit: usize, done: impl Fn(&Group) -> bool) -> bool {
        for _ in 0..limit {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }

    /// Steps `count` times.
    pub fn run(&mut self, count: usize) {
        for _ in 0..count {
            self.step();
        }
    }

    /// The replicas that are up.
    pub fn up(&self) -> impl Iterator<Item = (usize, &Replica)> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.replica.as_ref().map(|r| (i, r)))
    }

    /// The primary in normal status of the highest view, if any.
    pub fn primary(&self) -> Option<usize> {
        self.up()
            .filter(|(_, r)| r.role() == Role::Primary)
            .max_by_key(|(_, r)| r.view())
            .map(|(i, _)| i)
    }

    /// Whether the replicas that are up agree: one primary, every other
    /// replica its settled backup, the same view, the same log and every
    /// batch committed.
    pub fn settled(&self) -> bool {
        let Some(p) = self.primary() else {
            return false;
        };
        let p = self.replica(p);
        let head = p.head();
        self.up().all(|(_, r)| {
            r.settled()
                && r.view() == p.view()
                && r.head() == head
                && r.hash_at(head) == p.hash_at(head)
                && r.commit() == head
                && r.faulty() == 0
        })
    }

    /// Whether the replicas in `set` agree as in [`Group::settled`].
    pub fn settled_among(&self, set: &[usize]) -> bool {
        let Some(p) = set.iter().copied().find(|&i| {
            self.nodes[i]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() == Role::Primary)
        }) else {
            return false;
        };
        let p = self.replica(p);
        let head = p.head();
        set.iter().all(|&i| {
            self.nodes[i].replica.as_ref().is_some_and(|r| {
                r.settled()
                    && r.view() == p.view()
                    && r.head() == head
                    && r.hash_at(head) == p.hash_at(head)
                    && r.commit() == head
                    && r.faulty() == 0
            })
        })
    }

    /// Appends a batch of `records` at replica `i`.
    pub fn submit(&mut self, i: usize, records: &[&[u8]]) -> Result<Lsn, Refusal> {
        let mut batch = Records::new();
        for r in records {
            batch.push(r);
        }
        let mut result = None;
        self.with(i, |r, _, out| result = Some(r.submit(&batch, out)));
        result.expect("the replica is up")
    }

    /// Takes read `id` at replica `i`.
    pub fn read(&mut self, i: usize, id: u64) -> Result<(), Refusal> {
        let mut result = None;
        self.with(i, |r, now, out| result = Some(r.read(now, id, out)));
        result.expect("the replica is up")
    }

    /// Commits `count` batches of one record each through the primary,
    /// waiting for each. Returns the positions and chain hashes.
    pub fn commit_batches(&mut self, count: usize) -> Vec<(Lsn, u64)> {
        let mut done = Vec::new();
        for k in 0..count {
            let p = self.primary().expect("a primary");
            let payload = format!("record {k}");
            let last = self
                .submit(p, &[payload.as_bytes()])
                .expect("the primary takes it");
            let hash = self.replica(p).hash_at(last).expect("a chain hash");
            assert!(
                self.run_until(2_000, |g| g.replica(p).commit() >= last),
                "batch {k} is committed"
            );
            assert_eq!(self.replica(p).hash_at(last), Some(hash));
            done.push((last, hash));
        }
        done
    }

    /// The batches of replica `i`.
    pub fn batches(&self, i: usize) -> Vec<BatchState> {
        self.replica(i).batches().collect()
    }

    /// The messages replica `i` sent in `role` while recording.
    pub fn sent_as(&self, i: usize, role: Role) -> Vec<&Body> {
        self.sent
            .iter()
            .filter(|(from, _, _, r)| *from as usize == i && *r == Some(role))
            .map(|(_, _, m, _)| &m.body)
            .collect()
    }
}
