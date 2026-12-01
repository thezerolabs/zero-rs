//! One replica of a replication group, as a state machine.
//!
//! The replica is driven by calls that pass the time in: [`Replica::tick`],
//! [`Replica::receive`], [`Replica::disk_done`], and for clients
//! [`Replica::submit`] and [`Replica::read`]. Each appends what it decided
//! to an output list, for the caller to carry out in order (DX0506).
//!
//! How it works, in short:
//!
//! * Normal operation (DX0511). The primary appends a batch, sends it to the
//!   backups in a Prepare, and commits it once f + 1 replicas, itself among
//!   them, hold it durably and intact in the view. Backups acknowledge with
//!   a cumulative PrepareOk; the primary sends its commit point in every
//!   Prepare and in a Commit every heartbeat.
//! * View change (DX0512, DX0513, DX0514). A backup that hears nothing from
//!   its primary starts a view change. Each replica writes the view to its
//!   superblock before it says anything in it (DX0508); the new primary
//!   chooses a log from f + 1 DoViewChange messages, fetches it, and starts
//!   the view.
//! * Following a log (DX0515). A backup brings its log into line with the
//!   primary's by its headers, keeping what matches, truncating only at a
//!   batch shown to differ, never at or below its commit point, and
//!   fetching the rest by chain hash.
//! * Protocol-aware recovery (DX0514, DX0515, DX0518). A damaged batch is
//!   faulty, never absent: it is repaired in place with a copy from a peer
//!   whose chain hash matches the known one.
//! * Recovery (DX0510). A replica that cannot trust its superblock asks the
//!   others for the view with a nonce, and takes no part until it knows.
//!   Until it has brought its log into line with a primary's, it takes no
//!   part in view changes and writes no superblock.
//! * Stepping down (DX0521). A primary held up by a damaged batch above its
//!   commit point that no peer supplies starts a view change.
//! * Reads (DX0517). A read waits until the commit point reaches the
//!   primary's head as it was when the read came, and f backups have
//!   answered a heartbeat sent after that.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use zr_base::Rng;
use zr_core::{Lsn, Nanos, Records, Refusal, RefusalCode};
use zr_wal::SuperblockState;
use zr_wal::batch::{BatchHeader, batch_len, check_batch, decode_batch_header, encode_batch};

use crate::config::Config;
use crate::disk::{Boot, BootError, DiskDone, DiskOp};
use crate::log::{Entry, Log};
use crate::message::{Body, Message};

/// What a replica is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The primary of its view, in normal status: it takes appends and
    /// reads.
    Primary,
    /// A backup in normal status, following the primary of its view.
    Backup,
    /// In a view change, or waiting to hear from the primary of its view.
    ViewChange,
    /// Recovering after its superblock could not be trusted. It takes part
    /// in nothing until it knows the group's view.
    Recovering,
    /// Stopped after a write or a sync failed. Only a start from its disk
    /// brings it back.
    Stopped,
}

/// One effect of a call, for the caller to carry out in order.
#[derive(Clone, Debug)]
pub enum Output {
    /// Send a message to replica `to`. It may be lost: the protocol sends
    /// again whatever matters.
    Send {
        /// The replica to send it to.
        to: u16,
        /// The message.
        message: Message,
    },
    /// Give an operation to the store.
    Disk(DiskOp),
    /// The commit point moved to `lsn`: every record up to it is committed.
    Committed {
        /// The new commit point.
        lsn: Lsn,
    },
    /// The read `id` may be answered from the state at `lsn`, which is
    /// committed.
    ReadReady {
        /// The read.
        id: u64,
        /// The position the read sees.
        lsn: Lsn,
    },
    /// The read `id` was refused after it was taken.
    ReadFailed {
        /// The read.
        id: u64,
        /// Why.
        refusal: Refusal,
    },
    /// The replica's view or role changed. When a primary changes either,
    /// what it was given and has not reported committed may or may not
    /// commit.
    Role {
        /// The view.
        view: u64,
        /// The role.
        role: Role,
    },
}

/// Counts of what a replica has done since it started.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    /// View changes it started or joined.
    pub view_changes: u64,
    /// Views it started as their primary.
    pub views_started: u64,
    /// Recoveries with a nonce.
    pub recoveries: u64,
    /// Batches removed from its log by truncation.
    pub truncated: u64,
    /// Faulty batches replaced with a copy from a peer.
    pub repaired: u64,
    /// Batches found damaged while it ran.
    pub found_faulty: u64,
    /// Times the reading back of the log wrapped around.
    pub scrub_passes: u64,
    /// Events the protocol rules out, such as a peer's log that differs at
    /// a committed position. Always 0 unless something is wrong.
    pub anomalies: u64,
}

/// One batch of a replica's log, as the replica sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchState {
    /// Its first position.
    pub first: Lsn,
    /// Its last position.
    pub last: Lsn,
    /// Its chain hash, when known.
    pub hash: Option<u64>,
    /// Whether it is whole on disk, as far as the replica knows.
    pub intact: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Status {
    Normal,
    ViewChange,
    Recovering,
    Stopped,
}

/// A disk operation given to the store and not yet reported.
#[derive(Clone, Debug)]
enum Pending {
    /// An append or a replace.
    Write,
    Truncate,
    /// A read, to look for damage or to serve the batch to a peer.
    Read {
        first: u64,
        serve: Option<(u16, u64)>,
    },
    Superblock(SuperblockState),
}

/// Bringing the log into line with a source's (DX0515).
#[derive(Clone, Debug)]
struct Sync {
    /// The replica whose log is followed.
    source: u16,
    /// For a new primary: the source's log must be the one it offered.
    exact: bool,
    /// How far the source's log goes, as far as it has shown.
    goal: u64,
    /// This log equals the source's up to here.
    matched: u64,
    /// The source's headers have been seen up to here.
    shown: u64,
    /// The chain hash at `shown`.
    shown_hash: u64,
    /// The headers request outstanding: its `after`, and when it was sent.
    asked: Option<(u64, Nanos)>,
    /// Batches of the source to fetch and append, in order, after the end
    /// of this log.
    want: VecDeque<BatchHeader>,
}

/// What a DoViewChange said.
#[derive(Copy, Clone, Debug)]
struct Dvc {
    log_view: u64,
    commit: u64,
    head: u64,
    head_hash: u64,
}

/// A new primary making the chosen log its own.
#[derive(Clone, Debug)]
struct Install {
    from: u16,
    log_view: u64,
    head: u64,
    head_hash: u64,
    commit: u64,
    /// The superblock that starts the view has been given to the store.
    written: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// A batch to append, for a sync.
    Append,
    /// A faulty batch to replace.
    Replace,
}

/// A batch asked of a peer by chain hash.
#[derive(Clone, Debug)]
struct Fetch {
    hash: u64,
    kind: Kind,
    peer: u16,
    at: Nanos,
}

#[derive(Clone, Debug)]
struct ReadWait {
    id: u64,
    lsn: u64,
    round: u64,
}

/// One replica of a replication group.
#[derive(Debug)]
pub struct Replica {
    cfg: Config,
    f: usize,
    rng: Rng,
    status: Status,
    view: u64,
    log_view: u64,
    /// Whether the replica can vouch for its log view. One that started
    /// without a superblock it trusts cannot: its log may hold batches it
    /// acknowledged in a view it no longer knows, and offered under a log
    /// view lower than that one, the log could lose them to a shorter one
    /// in a view change. Until it is a backup that has brought its log into
    /// line with its primary's and taken the view as its log view, it takes
    /// no part in view changes, recovers again when it loses its primary,
    /// and writes no superblock, so that a restart finds it unanchored
    /// still (DX0510).
    anchored: bool,
    /// The superblock last given to the store, and the last it wrote.
    sb: SuperblockState,
    sb_durable: SuperblockState,
    ops: VecDeque<(u64, Pending)>,
    next_seq: u64,
    done_seq: u64,
    /// Appends, replaces and truncations given to the store and not yet
    /// reported.
    writes: usize,
    log: Log,
    commit: u64,
    /// How far the log may be read from the store (DX0538).
    readable: u64,
    // As primary.
    acks: Vec<u64>,
    rounds: Vec<u64>,
    round: u64,
    reads: VecDeque<ReadWait>,
    next_heartbeat: Nanos,
    /// Since when a faulty batch above the commit point has stood with the
    /// commit point not moving (DX0521).
    blocked_since: Option<Nanos>,
    // As backup.
    primary_commit: u64,
    seen_round: u64,
    sent_ack: u64,
    echo: bool,
    last_heard: Nanos,
    patience: Nanos,
    sync: Option<Sync>,
    early: BTreeMap<u64, (BatchHeader, Bytes)>,
    // In a view change.
    deadline: Nanos,
    svc: u32,
    svc_sent: Option<Nanos>,
    dvc_sent: Option<(Nanos, Dvc)>,
    dvcs: Vec<Option<Dvc>>,
    install: Option<Install>,
    // Recovering.
    nonce: u64,
    answers: Vec<Option<(u64, u64, u64)>>,
    recovery_sent: Nanos,
    // Fetching, repairing, serving and reading back.
    fetch: BTreeMap<u64, Fetch>,
    arrived: BTreeMap<u64, Bytes>,
    serving: usize,
    cache: BTreeMap<u64, (u64, Bytes)>,
    cache_order: VecDeque<u64>,
    next_scrub: Nanos,
    scrub_after: u64,
    /// The batch read back because a reader of the store found it damaged.
    checking: Option<u64>,
    counters: Counters,
}

impl Replica {
    /// Starts a replica from what its store found. `now` is mixed into the
    /// seed, so that each start draws other recovery nonces.
    ///
    /// With a superblock it trusts, the replica takes the view it last
    /// voted in and waits to hear from that view's primary; if it was that
    /// primary, it starts a view change instead (DX0512). Without one, it
    /// recovers first (DX0510).
    pub fn new(
        config: Config,
        boot: Boot,
        now: Nanos,
        out: &mut Vec<Output>,
    ) -> Result<Replica, BootError> {
        config.check().map_err(BootError)?;
        let n = config.replicas as usize;
        let mut log = Log::default();
        let mut open_end = false;
        for (i, b) in boot.batches.iter().enumerate() {
            if b.first != log.head() + 1 || open_end {
                return Err(BootError("the log's batches do not follow each other"));
            }
            let (last, hash) = match b.header {
                Some(h) if h.first.0 != b.first => {
                    return Err(BootError("a batch's header names another position"));
                }
                Some(h) => (h.last().0, Some(h.hash())),
                None if b.intact => return Err(BootError("an intact batch has no header")),
                None => match boot.batches.get(i + 1) {
                    Some(next) if next.first > b.first => (next.first - 1, None),
                    Some(_) => return Err(BootError("the log's batches do not follow each other")),
                    None => {
                        open_end = true;
                        (b.first, None)
                    }
                },
            };
            log.push(Entry {
                first: b.first,
                last,
                hash,
                header: b.header,
                intact: b.intact,
                written: 0,
            });
        }
        log.derive_hashes();
        let blank = SuperblockState {
            cluster_id: config.cluster_id,
            partition: config.partition,
            ..SuperblockState::default()
        };
        let mut r = Replica {
            f: config.faults(),
            rng: Rng::new(config.seed ^ now.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            status: Status::ViewChange,
            view: 0,
            log_view: 0,
            anchored: true,
            sb: blank,
            sb_durable: blank,
            ops: VecDeque::new(),
            next_seq: 1,
            done_seq: 0,
            writes: 0,
            log,
            commit: 0,
            readable: 0,
            acks: vec![0; n],
            rounds: vec![0; n],
            round: 0,
            reads: VecDeque::new(),
            next_heartbeat: now,
            blocked_since: None,
            primary_commit: 0,
            seen_round: 0,
            sent_ack: 0,
            echo: false,
            last_heard: now,
            patience: config.election_timeout,
            sync: None,
            early: BTreeMap::new(),
            deadline: now,
            svc: 0,
            svc_sent: None,
            dvc_sent: None,
            dvcs: vec![None; n],
            install: None,
            nonce: 0,
            answers: vec![None; n],
            recovery_sent: now,
            fetch: BTreeMap::new(),
            arrived: BTreeMap::new(),
            serving: 0,
            cache: BTreeMap::new(),
            cache_order: VecDeque::new(),
            next_scrub: now + config.scrub_interval,
            scrub_after: 0,
            checking: None,
            counters: Counters::default(),
            cfg: config,
        };
        r.check_chain()?;
        match boot.superblock {
            Some(sb) => {
                if sb.cluster_id != r.cfg.cluster_id || sb.partition != r.cfg.partition {
                    return Err(BootError(
                        "the superblock is for another cluster or partition",
                    ));
                }
                if sb.view > sb.voted_view {
                    return Err(BootError("the superblock's log view is after its view"));
                }
                let c = sb.commit_lsn.0;
                if open_end && c >= r.log.head() {
                    r.log.set_last_end(c);
                }
                if c > r.log.head() {
                    return Err(BootError(
                        "the log ends before the superblock's commit point",
                    ));
                }
                if !r.log.ends_at(c) {
                    return Err(BootError("no batch ends at the superblock's commit point"));
                }
                if c > 0 {
                    let i = r.log.index_holding(c).unwrap_or(0);
                    let known = r.log.get(i).hash;
                    match known {
                        Some(h) if h != sb.commit_chain_hash => {
                            return Err(BootError(
                                "the chain hash at the commit point is not the superblock's",
                            ));
                        }
                        Some(_) => {}
                        None => r.log.learn(i, sb.commit_chain_hash, None),
                    }
                }
                r.view = sb.voted_view;
                r.log_view = sb.view;
                r.commit = c;
                r.sb = sb;
                r.sb_durable = sb;
                if r.primary_of(r.view) == r.cfg.replica {
                    r.start_view_change(now, r.view + 1, out);
                } else {
                    r.deadline = now + r.spread();
                    out.push(Output::Role {
                        view: r.view,
                        role: Role::ViewChange,
                    });
                }
            }
            None => {
                // In a group of one there is no other log to rank its own
                // against.
                r.anchored = r.cfg.replicas == 1;
                r.begin_recovery(now, out);
            }
        }
        r.progress(now, out);
        Ok(r)
    }

    /// Checks that the batches whose hashes are known chain into each
    /// other.
    fn check_chain(&self) -> Result<(), BootError> {
        for i in 0..self.log.len() {
            let Some(h) = self.log.get(i).header else {
                continue;
            };
            let parent = if i == 0 {
                Some(0)
            } else {
                self.log.get(i - 1).hash
            };
            if parent.is_some_and(|p| p != h.parent) {
                return Err(BootError("the log's chain hashes do not follow each other"));
            }
        }
        Ok(())
    }

    // ----- Calls -----

    /// Lets time pass: heartbeats, timeouts, requests sent again, and
    /// reading back the log.
    pub fn tick(&mut self, now: Nanos, out: &mut Vec<Output>) {
        match self.status {
            Status::Stopped => return,
            Status::Recovering => {
                if now >= self.recovery_sent + self.cfg.request_timeout {
                    self.send_all(Body::Recovery { nonce: self.nonce }, out);
                    self.recovery_sent = now;
                }
            }
            Status::ViewChange => {
                if now >= self.deadline {
                    self.start_view_change(now, self.view + 1, out);
                } else {
                    if self.svc_sent.is_some_and(|t| now >= t + self.cfg.heartbeat) {
                        self.send_all(Body::StartViewChange, out);
                        self.svc_sent = Some(now);
                    }
                    let primary = self.primary_of(self.view);
                    if let Some((t, d)) = self.dvc_sent
                        && now >= t + self.cfg.heartbeat
                        && primary != self.cfg.replica
                    {
                        self.send_dvc(primary, d, out);
                        self.dvc_sent = Some((now, d));
                    }
                }
            }
            Status::Normal => {
                if self.is_primary() {
                    if self.blocked(now) {
                        self.start_view_change(now, self.view + 1, out);
                    } else if now >= self.next_heartbeat {
                        self.heartbeat(now, out);
                    }
                } else if now >= self.last_heard + self.patience {
                    if self.anchored {
                        self.start_view_change(now, self.view + 1, out);
                    } else {
                        self.begin_recovery(now, out);
                    }
                }
            }
        }
        let timeout = self.cfg.request_timeout;
        if let Some(s) = self.sync.as_mut()
            && s.asked.is_some_and(|(_, t)| now >= t + timeout)
        {
            s.asked = None;
        }
        self.retry_fetches(now, out);
        self.scrub(now, out);
        self.progress(now, out);
    }

    /// Takes a message from a peer.
    pub fn receive(&mut self, now: Nanos, message: Message, out: &mut Vec<Output>) {
        let Message {
            cluster_id,
            partition,
            from,
            view,
            body,
        } = message;
        if self.status == Status::Stopped
            || cluster_id != self.cfg.cluster_id
            || partition != self.cfg.partition
            || from >= self.cfg.replicas
            || from == self.cfg.replica
        {
            return;
        }
        match body {
            Body::Recovery { nonce } => self.on_recovery(from, nonce, out),
            Body::RecoveryResponse { .. } => self.on_recovery_response(now, from, view, body, out),
            Body::RepairRequest { first, hash } => {
                self.on_repair_request(now, from, view, first, hash, out)
            }
            Body::Repair { first, hash, frame } => self.on_repair(first, hash, frame, out),
            _ if self.status == Status::Recovering => {}
            Body::HeadersRequest { after } => self.on_headers_request(now, from, view, after, out),
            Body::Headers { .. } => self.on_headers(now, from, view, body, out),
            Body::StartViewChange => self.on_svc(now, from, view, out),
            Body::DoViewChange {
                log_view,
                commit,
                head,
                head_hash,
            } => {
                let d = Dvc {
                    log_view,
                    commit,
                    head,
                    head_hash,
                };
                self.on_dvc(now, from, view, d, out)
            }
            Body::StartView { commit, head } => {
                self.on_start_view(now, from, view, commit, head, out)
            }
            Body::Prepare { commit, frame } => self.on_prepare(now, from, view, commit, frame, out),
            Body::PrepareOk { head, hash, round } => {
                self.on_prepare_ok(from, view, head, hash, round)
            }
            Body::Commit { .. } => self.on_commit(now, from, view, body, out),
        }
        self.progress(now, out);
    }

    /// Takes the report of the oldest disk operation not yet reported.
    pub fn disk_done(&mut self, now: Nanos, done: DiskDone, out: &mut Vec<Output>) {
        if self.status == Status::Stopped {
            return;
        }
        let Some((seq, op)) = self.ops.pop_front() else {
            self.counters.anomalies += 1;
            return;
        };
        self.done_seq = seq;
        if done == DiskDone::Failed {
            self.stop(out);
            return;
        }
        match op {
            Pending::Write | Pending::Truncate => self.writes -= 1,
            Pending::Superblock(state) => self.sb_durable = state,
            Pending::Read { first, serve } => {
                let bytes = match done {
                    DiskDone::Read(b) => b,
                    _ => None,
                };
                self.read_done(seq, first, serve, bytes, out);
            }
        }
        self.progress(now, out);
    }

    /// Appends `records` as one batch, if this replica is the primary.
    /// Returns the position of the last record. The batch is committed
    /// once [`Output::Committed`] reaches that position and the chain hash
    /// there is still the one [`Replica::hash_at`] gives now.
    pub fn submit(&mut self, records: &Records, out: &mut Vec<Output>) -> Result<Lsn, Refusal> {
        if !self.is_primary() {
            return Err(self.not_leader());
        }
        if records.is_empty() {
            return Err(Refusal::new(RefusalCode::BadMessage, "an empty batch"));
        }
        let len = batch_len(records);
        if len > self.cfg.max_batch_bytes {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                "the batch is larger than a replica takes",
            ));
        }
        let uncommitted = self.log.len() - self.log.index_after(self.commit);
        if uncommitted >= self.cfg.pipeline
            || self.log.len() >= self.cfg.max_batches
            || !self.room()
        {
            return Err(Refusal::overloaded(1));
        }
        let head = self.log.head();
        let Some(parent) = self.log.hash_at(head) else {
            self.counters.anomalies += 1;
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log's head has no chain hash",
            ));
        };
        let mut buf = Vec::with_capacity(len);
        encode_batch(&mut buf, Lsn(head + 1), self.view, parent, records);
        let frame = Bytes::from(buf);
        let h = decode_batch_header(&frame)
            .map_err(|_| Refusal::new(RefusalCode::Internal, "a new batch failed its checks"))?;
        self.append(h, frame.clone(), out);
        let commit = self.commit;
        self.send_all(Body::Prepare { commit, frame }, out);
        Ok(h.last())
    }

    /// Takes read `id`, if this replica is the primary. The read is
    /// answered by [`Output::ReadReady`] once it is safe (DX0517), or
    /// refused by [`Output::ReadFailed`] if the replica leaves the view.
    pub fn read(&mut self, now: Nanos, id: u64, out: &mut Vec<Output>) -> Result<(), Refusal> {
        if !self.is_primary() {
            return Err(self.not_leader());
        }
        if self.reads.len() >= self.cfg.reads_waiting {
            return Err(Refusal::overloaded(1));
        }
        // The read's own round, sent after it came. A round sent earlier
        // cannot stand in for it, even at the same time by the clock: a
        // coarse clock gives two moments one time, and a backup may have
        // answered that round before the read came, then left the view
        // (DX0517).
        self.heartbeat(now, out);
        self.reads.push_back(ReadWait {
            id,
            lsn: self.log.head(),
            round: self.round,
        });
        self.check_reads(out);
        Ok(())
    }

    /// Reads back the batch that holds `lsn`, as the scrubber does, because
    /// something that reads the log from the store found it damaged there. A
    /// batch that reads back damaged is faulty, and is repaired from the
    /// peers (DX0518). One such read is on its way at a time.
    pub fn suspect(&mut self, lsn: Lsn, out: &mut Vec<Output>) {
        if self.status == Status::Stopped || self.checking.is_some() || !self.room() {
            return;
        }
        let Some(i) = self.log.index_holding(lsn.0) else {
            return;
        };
        let e = self.log.get(i);
        if !e.intact || e.hash.is_none() {
            return;
        }
        let first = e.first;
        self.checking = Some(first);
        let pending = Pending::Read { first, serve: None };
        self.issue(DiskOp::Read { first }, pending, out);
    }

    // ----- What a caller may look at -----

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The view the replica is in.
    pub fn view(&self) -> u64 {
        self.view
    }

    /// The last view in which its log was accepted as that view's.
    pub fn log_view(&self) -> u64 {
        self.log_view
    }

    /// What it is doing.
    pub fn role(&self) -> Role {
        match self.status {
            Status::Normal if self.is_primary() => Role::Primary,
            Status::Normal => Role::Backup,
            Status::ViewChange => Role::ViewChange,
            Status::Recovering => Role::Recovering,
            Status::Stopped => Role::Stopped,
        }
    }

    /// Its commit point.
    pub fn commit(&self) -> Lsn {
        Lsn(self.commit)
    }

    /// The last position of its log.
    pub fn head(&self) -> Lsn {
        Lsn(self.log.head())
    }

    /// The chain hash at `lsn` in its log, if a batch ends there and its
    /// hash is known; 0 at position 0.
    pub fn hash_at(&self, lsn: Lsn) -> Option<u64> {
        self.log.hash_at(lsn.0)
    }

    /// How many of its batches are faulty or of unknown chain hash.
    pub fn faulty(&self) -> usize {
        self.log.faulty().union(self.log.unknown()).count()
    }

    /// The batches of its log, in order.
    pub fn batches(&self) -> impl Iterator<Item = BatchState> + '_ {
        self.log.entries().iter().map(|e| BatchState {
            first: Lsn(e.first),
            last: Lsn(e.last),
            hash: e.hash,
            intact: e.intact,
        })
    }

    /// The batch of its log that holds `lsn`, if one does.
    pub fn batch_holding(&self, lsn: Lsn) -> Option<BatchState> {
        let e = self.log.get(self.log.index_holding(lsn.0)?);
        Some(BatchState {
            first: Lsn(e.first),
            last: Lsn(e.last),
            hash: e.hash,
            intact: e.intact,
        })
    }

    /// Whether it is in normal status with its log in line with its
    /// primary's: the primary itself, or a backup that has accepted the
    /// primary's log and holds all it has been shown of it.
    pub fn settled(&self) -> bool {
        match self.status {
            Status::Normal if self.is_primary() => true,
            Status::Normal => {
                self.log_view == self.view
                    && self.sync.as_ref().is_some_and(|s| {
                        s.want.is_empty() && s.matched == self.log.head() && s.matched >= s.goal
                    })
            }
            _ => false,
        }
    }

    /// What it has done since it started.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The last position its log can be read up to from its store: every
    /// batch up to here is committed, its write has completed and it was
    /// found whole. The log can hold batches past the commit point that a
    /// view change truncates, and a batch at or below the commit point whose
    /// write is still on its way can hold what was there before, so whatever
    /// reads the log on this replica stops here (DX0538).
    pub fn readable(&self) -> Lsn {
        Lsn(self.readable)
    }

    /// The primary it follows, when it knows one: in normal status the
    /// primary of its view, which is itself when it is the primary.
    pub fn leader(&self) -> Option<u16> {
        (self.status == Status::Normal).then(|| self.primary_of(self.view))
    }

    // ----- Helpers -----

    fn primary_of(&self, view: u64) -> u16 {
        (view % u64::from(self.cfg.replicas)) as u16
    }

    fn is_primary(&self) -> bool {
        self.status == Status::Normal && self.primary_of(self.view) == self.cfg.replica
    }

    /// A timeout between the election timeout and twice that.
    fn spread(&mut self) -> Nanos {
        self.cfg.election_timeout + self.rng.below(self.cfg.election_timeout)
    }

    fn not_leader(&self) -> Refusal {
        match self.status {
            Status::Normal => {
                Refusal::not_leader(Some(self.primary_of(self.view)), "this replica is a backup")
            }
            Status::Stopped => Refusal::new(RefusalCode::Stopped, "the replica has stopped"),
            _ => Refusal::not_leader(None, "the group is changing views"),
        }
    }

    fn send(&self, to: u16, body: Body, out: &mut Vec<Output>) {
        out.push(Output::Send {
            to,
            message: Message {
                cluster_id: self.cfg.cluster_id,
                partition: self.cfg.partition,
                from: self.cfg.replica,
                view: self.view,
                body,
            },
        });
    }

    fn send_all(&self, body: Body, out: &mut Vec<Output>) {
        for to in 0..self.cfg.replicas {
            if to != self.cfg.replica {
                self.send(to, body.clone(), out);
            }
        }
    }

    fn send_dvc(&self, to: u16, d: Dvc, out: &mut Vec<Output>) {
        let body = Body::DoViewChange {
            log_view: d.log_view,
            commit: d.commit,
            head: d.head,
            head_hash: d.head_hash,
        };
        self.send(to, body, out);
    }

    /// A peer other than this replica, drawn at random.
    fn pick_peer(&mut self) -> u16 {
        let me = self.cfg.replica;
        let p = self.rng.below(u64::from(self.cfg.replicas) - 1) as u16;
        if p >= me { p + 1 } else { p }
    }

    /// The most disk operations outstanding before appends, reads and
    /// repairs wait (DX0519).
    fn room(&self) -> bool {
        self.ops.len() < 2 * self.cfg.pipeline + 4 * self.cfg.fetch_window + 64
    }

    fn issue(&mut self, op: DiskOp, pending: Pending, out: &mut Vec<Output>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if matches!(pending, Pending::Write | Pending::Truncate) {
            self.writes += 1;
        }
        self.ops.push_back((seq, pending));
        out.push(Output::Disk(op));
        seq
    }

    fn write_superblock(&mut self, out: &mut Vec<Output>) {
        if !self.anchored {
            // Only the write that takes the view as the log view anchors
            // the replica; until then its superblock stays one it does not
            // trust (DX0510).
            if self.log_view == 0 || self.log_view != self.view {
                return;
            }
            self.anchored = true;
        }
        let Some(hash) = self.log.hash_at(self.commit) else {
            self.counters.anomalies += 1;
            return;
        };
        let state = SuperblockState {
            cluster_id: self.cfg.cluster_id,
            partition: self.cfg.partition,
            view: self.log_view,
            voted_view: self.view,
            commit_lsn: Lsn(self.commit),
            commit_chain_hash: hash,
        };
        self.sb = state;
        self.issue(DiskOp::Superblock(state), Pending::Superblock(state), out);
    }

    fn append(&mut self, h: BatchHeader, frame: Bytes, out: &mut Vec<Output>) {
        let first = h.first.0;
        let op = DiskOp::Append {
            first,
            frame: frame.clone(),
        };
        let seq = self.issue(op, Pending::Write, out);
        self.log.push(Entry {
            first,
            last: h.last().0,
            hash: Some(h.hash()),
            header: Some(h),
            intact: true,
            written: seq,
        });
        self.remember(first, h.hash(), frame);
    }

    fn replace(&mut self, i: usize, h: BatchHeader, frame: Bytes, out: &mut Vec<Output>) {
        let first = h.first.0;
        let op = DiskOp::Replace {
            first,
            frame: frame.clone(),
        };
        let seq = self.issue(op, Pending::Write, out);
        self.log.rewritten(i, h, seq);
        if i > 0 && self.log.get(i - 1).hash.is_none() {
            self.log.learn(i - 1, h.parent, None);
        }
        self.counters.repaired += 1;
        self.remember(first, h.hash(), frame);
    }

    /// Removes the batches after `after`. Never at or below the commit
    /// point (DX0515).
    fn truncate(&mut self, after: u64, out: &mut Vec<Output>) {
        if after < self.commit {
            self.counters.anomalies += 1;
            return;
        }
        if self.log.head() <= after {
            return;
        }
        let removed = self.log.truncate_after(after);
        self.counters.truncated += removed as u64;
        self.issue(DiskOp::Truncate { after }, Pending::Truncate, out);
        self.fetch
            .retain(|&first, f| f.kind == Kind::Append || first <= after);
    }

    /// Keeps a recent batch for peers that ask for it.
    fn remember(&mut self, first: u64, hash: u64, frame: Bytes) {
        if self.cache.insert(first, (hash, frame)).is_none() {
            self.cache_order.push_back(first);
        }
        let cap = 2 * self.cfg.pipeline + 64;
        while self.cache.len() > cap {
            let Some(old) = self.cache_order.pop_front() else {
                break;
            };
            self.cache.remove(&old);
        }
    }

    fn set_commit(&mut self, c: u64, out: &mut Vec<Output>) {
        self.commit = c;
        self.blocked_since = None;
        out.push(Output::Committed { lsn: Lsn(c) });
        let since = self
            .log
            .index_after(c)
            .saturating_sub(self.log.index_after(self.sb.commit_lsn.0));
        if since as u64 >= self.cfg.commit_every {
            self.write_superblock(out);
        }
    }

    /// Whether this primary has stood behind its own damage for an election
    /// timeout: a faulty batch above its commit point, and the commit point
    /// not moving. Either no peer holds the batch, and then it was never
    /// committed and only a new view, chosen from logs without it, can move
    /// on; or no peer can be reached, and then a new view is due anyway
    /// (DX0521).
    fn blocked(&mut self, now: Nanos) -> bool {
        let damaged = self.log.faulty().range(self.commit + 1..).next().is_some();
        if self.cfg.replicas < 2 || !damaged {
            self.blocked_since = None;
            return false;
        }
        let since = *self.blocked_since.get_or_insert(now);
        now >= since + self.cfg.election_timeout
    }

    /// The highest position up to `upto` below which every batch above the
    /// commit point is durable and intact.
    fn durable_point(&self, upto: u64) -> u64 {
        let mut p = self.commit.min(upto);
        for i in self.log.index_after(self.commit)..self.log.len() {
            let e = self.log.get(i);
            if e.last > upto || !e.intact || e.written > self.done_seq || e.hash.is_none() {
                break;
            }
            p = e.last;
        }
        p
    }

    /// Whether the log may be offered in a view change (DX0514): no write
    /// outstanding, every chain hash known, and nothing faulty above the
    /// commit point.
    fn clean(&self) -> bool {
        self.writes == 0
            && self.log.unknown().is_empty()
            && self.log.faulty().range(self.commit + 1..).next().is_none()
    }

    fn stop(&mut self, out: &mut Vec<Output>) {
        self.status = Status::Stopped;
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::new(RefusalCode::Stopped, "the replica has stopped"),
            });
        }
        out.push(Output::Role {
            view: self.view,
            role: Role::Stopped,
        });
    }

    /// Forgets what belonged to the view being left.
    fn clear_view_state(&mut self, out: &mut Vec<Output>) {
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::not_leader(None, "the primary left its view"),
            });
        }
        self.acks.fill(0);
        self.rounds.fill(0);
        self.round = 0;
        self.blocked_since = None;
        self.primary_commit = 0;
        self.seen_round = 0;
        self.sent_ack = 0;
        self.echo = false;
        self.sync = None;
        self.early.clear();
        self.install = None;
        self.svc = 0;
        self.svc_sent = None;
        self.dvc_sent = None;
        self.dvcs.fill(None);
        self.fetch.retain(|_, f| f.kind == Kind::Replace);
        self.arrived.clear();
    }

    /// Does whatever the state now allows.
    fn progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        match self.status {
            Status::Stopped => return,
            Status::Recovering => {}
            Status::ViewChange => {
                self.view_change_progress(now, out);
                if self.install.is_some() {
                    self.sync_progress(now, out);
                    self.finish_install(now, out);
                }
            }
            Status::Normal => {
                if self.is_primary() {
                    self.try_commit(out);
                } else {
                    self.sync_progress(now, out);
                    self.follow_commit(out);
                    self.declare(out);
                    self.ack(out);
                }
            }
        }
        self.request_repairs(now, out);
        self.advance_readable();
    }

    /// Moves the readable point over each batch after it that is
    /// committed, written in its committed form and whole. It never moves
    /// back: a batch it has passed is the committed one wherever its copy
    /// on disk is whole, and a copy that is not fails its checksum when it
    /// is read (DX0538).
    fn advance_readable(&mut self) {
        let mut i = self.log.index_after(self.readable);
        while i < self.log.len() {
            let e = self.log.get(i);
            if e.last > self.commit
                || !e.intact
                || e.written > self.done_seq
                || e.hash.is_none()
                || self.log.faulty().contains(&e.first)
            {
                break;
            }
            self.readable = e.last;
            i += 1;
        }
    }

    // ----- Normal operation -----

    fn heartbeat(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.round += 1;
        let body = Body::Commit {
            commit: self.commit,
            head: self.log.head(),
            round: self.round,
        };
        self.send_all(body, out);
        self.next_heartbeat = now + self.cfg.heartbeat;
    }

    fn try_commit(&mut self, out: &mut Vec<Output>) {
        let own = self.durable_point(self.log.head());
        let me = self.cfg.replica as usize;
        let mut points: Vec<u64> = (0..self.acks.len())
            .map(|j| if j == me { own } else { self.acks[j] })
            .collect();
        points.sort_unstable_by(|a, b| b.cmp(a));
        let c = points[self.f];
        if c > self.commit {
            self.set_commit(c, out);
        }
        self.check_reads(out);
    }

    fn check_reads(&mut self, out: &mut Vec<Output>) {
        let me = self.cfg.replica as usize;
        while let Some(r) = self.reads.front() {
            if self.commit < r.lsn {
                break;
            }
            let answered = (0..self.rounds.len())
                .filter(|&j| j != me && self.rounds[j] >= r.round)
                .count();
            if answered < self.f {
                break;
            }
            out.push(Output::ReadReady {
                id: r.id,
                lsn: Lsn(r.lsn),
            });
            self.reads.pop_front();
        }
    }

    fn on_prepare_ok(&mut self, from: u16, view: u64, head: u64, hash: u64, round: u64) {
        if view != self.view || !self.is_primary() {
            return;
        }
        let j = from as usize;
        self.rounds[j] = self.rounds[j].max(round);
        if head > self.acks[j] && self.log.hash_at(head) == Some(hash) {
            self.acks[j] = head;
        }
    }

    /// A message from the primary of `view`: follows it into that view if
    /// it is a later one, or out of a view change into normal status.
    /// Returns whether the message is to be acted on.
    fn follow(&mut self, now: Nanos, from: u16, view: u64, out: &mut Vec<Output>) -> bool {
        if view < self.view || from != self.primary_of(view) {
            return false;
        }
        if view > self.view {
            self.view = view;
            self.clear_view_state(out);
            self.write_superblock(out);
            self.counters.view_changes += 1;
            self.become_backup(now, out);
        } else {
            match self.status {
                Status::Normal => {}
                Status::ViewChange => {
                    self.clear_view_state(out);
                    self.become_backup(now, out);
                }
                Status::Recovering | Status::Stopped => return false,
            }
        }
        self.last_heard = now;
        true
    }

    fn become_backup(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.status = Status::Normal;
        self.patience = self.spread();
        self.last_heard = now;
        let s = self.new_sync(self.primary_of(self.view), false);
        self.sync = Some(s);
        out.push(Output::Role {
            view: self.view,
            role: Role::Backup,
        });
    }

    fn on_prepare(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        commit: u64,
        frame: Bytes,
        out: &mut Vec<Output>,
    ) {
        if frame.len() > self.cfg.max_batch_bytes {
            return;
        }
        let Ok(h) = check_batch(&frame) else {
            return;
        };
        if h.view > view || !self.follow(now, from, view, out) {
            return;
        }
        self.primary_commit = self.primary_commit.max(commit);
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        s.goal = s.goal.max(h.last().0);
        self.offer(h, frame, out);
    }

    fn on_commit(&mut self, now: Nanos, from: u16, view: u64, body: Body, out: &mut Vec<Output>) {
        let Body::Commit {
            commit,
            head,
            round,
        } = body
        else {
            return;
        };
        if !self.follow(now, from, view, out) {
            return;
        }
        self.primary_commit = self.primary_commit.max(commit);
        self.seen_round = self.seen_round.max(round);
        self.echo = true;
        if let Some(s) = self.sync.as_mut() {
            s.goal = s.goal.max(head);
        }
    }

    fn on_start_view(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        commit: u64,
        head: u64,
        out: &mut Vec<Output>,
    ) {
        if !self.follow(now, from, view, out) {
            return;
        }
        self.primary_commit = self.primary_commit.max(commit);
        if let Some(s) = self.sync.as_mut() {
            s.goal = s.goal.max(head);
        }
    }

    /// A backup's commit point: the primary's, as far as this log is known
    /// to equal the primary's.
    fn follow_commit(&mut self, out: &mut Vec<Output>) {
        let Some(s) = &self.sync else {
            return;
        };
        let c = self.primary_commit.min(s.matched);
        if c > self.commit && self.log.hash_at(c).is_some() {
            self.set_commit(c, out);
        }
    }

    /// A backup accepts the primary's log as its view's once it holds all
    /// of it the primary had when it was last heard from, and drops
    /// anything of its own beyond that (DX0508, DX0515).
    fn declare(&mut self, out: &mut Vec<Output>) {
        if self.log_view == self.view {
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        if !s.want.is_empty() || s.matched < s.goal || s.matched < self.commit {
            return;
        }
        let m = s.matched;
        if self.log.head() > m {
            self.truncate(m, out);
        }
        self.log_view = self.view;
        self.write_superblock(out);
    }

    fn ack(&mut self, out: &mut Vec<Output>) {
        let Some(s) = &self.sync else {
            return;
        };
        let ready = self.sb_durable.view == self.view && self.sb_durable.voted_view == self.view;
        let point = if ready {
            self.durable_point(s.matched)
        } else {
            0
        };
        if point > self.sent_ack || self.echo {
            let hash = self.log.hash_at(point).unwrap_or(0);
            let body = Body::PrepareOk {
                head: point,
                hash,
                round: self.seen_round,
            };
            self.send(self.primary_of(self.view), body, out);
            self.sent_ack = self.sent_ack.max(point);
            self.echo = false;
        }
    }

    // ----- View change -----

    fn start_view_change(&mut self, now: Nanos, view: u64, out: &mut Vec<Output>) {
        self.view = view;
        self.status = Status::ViewChange;
        self.clear_view_state(out);
        self.counters.view_changes += 1;
        self.deadline = now + self.spread();
        self.write_superblock(out);
        out.push(Output::Role {
            view,
            role: Role::ViewChange,
        });
    }

    /// In a view change, a message from the new view's primary shows that
    /// it is at work on the view: the wait for it starts again.
    fn heard_from_new_primary(&mut self, now: Nanos, from: u16, view: u64) {
        if self.status == Status::ViewChange && view == self.view && from == self.primary_of(view) {
            self.deadline = self.deadline.max(now + self.cfg.election_timeout);
        }
    }

    fn on_svc(&mut self, now: Nanos, from: u16, view: u64, out: &mut Vec<Output>) {
        if !self.anchored {
            return;
        }
        if view > self.view {
            self.start_view_change(now, view, out);
        }
        if view != self.view {
            return;
        }
        match self.status {
            Status::ViewChange => {
                self.svc |= 1 << from;
                self.heard_from_new_primary(now, from, view);
            }
            Status::Normal if self.is_primary() => {
                let body = Body::StartView {
                    commit: self.commit,
                    head: self.log.head(),
                };
                self.send(from, body, out);
            }
            _ => {}
        }
    }

    fn on_dvc(&mut self, now: Nanos, from: u16, view: u64, d: Dvc, out: &mut Vec<Output>) {
        if !self.anchored || self.primary_of(view) != self.cfg.replica {
            return;
        }
        if view > self.view {
            self.start_view_change(now, view, out);
        }
        if view != self.view {
            return;
        }
        match self.status {
            Status::ViewChange => {
                // Its sender has written the view to its superblock, as one
                // that sent StartViewChange has.
                self.svc |= 1 << from;
                if self.install.is_none() {
                    self.dvcs[from as usize] = Some(d);
                }
            }
            Status::Normal => {
                let body = Body::StartView {
                    commit: self.commit,
                    head: self.log.head(),
                };
                self.send(from, body, out);
            }
            _ => {}
        }
    }

    fn view_change_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let me = self.cfg.replica;
        let primary = self.primary_of(self.view);
        if !self.anchored || self.sb_durable.voted_view < self.view {
            return;
        }
        if self.svc_sent.is_none() {
            self.send_all(Body::StartViewChange, out);
            self.svc_sent = Some(now);
        }
        if self.dvc_sent.is_none() && self.svc.count_ones() as usize >= self.f && self.clean() {
            let head = self.log.head();
            let d = Dvc {
                log_view: self.sb_durable.view,
                commit: self.commit,
                head,
                head_hash: self.log.hash_at(head).unwrap_or(0),
            };
            if primary == me {
                self.dvcs[me as usize] = Some(d);
            } else {
                self.send_dvc(primary, d, out);
            }
            self.dvc_sent = Some((now, d));
        }
        if primary == me && self.install.is_none() {
            self.choose(now);
        }
    }

    /// The new primary chooses the log the view starts from: the one with
    /// the highest log view, then the highest head, from f + 1
    /// DoViewChange messages.
    fn choose(&mut self, now: Nanos) {
        let me = self.cfg.replica;
        let got: Vec<(u16, Dvc)> = self
            .dvcs
            .iter()
            .enumerate()
            .filter_map(|(j, d)| d.map(|d| (j as u16, d)))
            .collect();
        if got.len() < self.f + 1 {
            return;
        }
        let mut best = got[0];
        for &(j, d) in &got[1..] {
            let key = (d.log_view, d.head);
            let top = (best.1.log_view, best.1.head);
            if key > top || (key == top && j == me) {
                best = (j, d);
            }
        }
        let commit = got.iter().map(|(_, d)| d.commit).max().unwrap_or(0);
        if commit > best.1.head {
            self.counters.anomalies += 1;
        }
        self.install = Some(Install {
            from: best.0,
            log_view: best.1.log_view,
            head: best.1.head,
            head_hash: best.1.head_hash,
            commit: commit.min(best.1.head),
            written: false,
        });
        if best.0 != me {
            let mut s = self.new_sync(best.0, true);
            s.goal = best.1.head;
            self.sync = Some(s);
        }
        self.deadline = self.deadline.max(now + self.cfg.election_timeout);
    }

    fn finish_install(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some(inst) = self.install.clone() else {
            return;
        };
        if inst.written {
            if self.sb_durable.view == self.view && self.sb_durable.voted_view == self.view {
                self.become_primary(now, out);
            }
            return;
        }
        if inst.from != self.cfg.replica {
            let Some(s) = &self.sync else {
                return;
            };
            if s.matched < inst.head || !s.want.is_empty() {
                return;
            }
        } else if self.log.head() != inst.head {
            self.counters.anomalies += 1;
            return;
        }
        if inst.head < self.commit {
            self.counters.anomalies += 1;
            return;
        }
        if self.log.head() > inst.head {
            self.truncate(inst.head, out);
        }
        let commit = self.commit.max(inst.commit);
        if self.log.faulty().range(commit + 1..).next().is_some() {
            return;
        }
        if commit > self.commit {
            self.set_commit(commit, out);
        }
        self.log_view = self.view;
        self.sync = None;
        self.fetch.retain(|_, f| f.kind == Kind::Replace);
        self.arrived.clear();
        self.write_superblock(out);
        if let Some(i) = self.install.as_mut() {
            i.written = true;
        }
    }

    fn become_primary(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.install = None;
        self.status = Status::Normal;
        self.acks.fill(0);
        self.rounds.fill(0);
        self.counters.views_started += 1;
        out.push(Output::Role {
            view: self.view,
            role: Role::Primary,
        });
        let body = Body::StartView {
            commit: self.commit,
            head: self.log.head(),
        };
        self.send_all(body, out);
        self.next_heartbeat = now + self.cfg.heartbeat;
        self.try_commit(out);
    }

    // ----- Recovery -----

    fn begin_recovery(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.counters.recoveries += 1;
        if self.cfg.replicas == 1 {
            // A group of one has no one to ask and no one to mislead.
            self.start_view_change(now, self.view + 1, out);
            return;
        }
        self.clear_view_state(out);
        self.status = Status::Recovering;
        self.nonce = self.rng.next_u64();
        self.answers.fill(None);
        out.push(Output::Role {
            view: self.view,
            role: Role::Recovering,
        });
        self.send_all(Body::Recovery { nonce: self.nonce }, out);
        self.recovery_sent = now;
    }

    fn on_recovery(&mut self, from: u16, nonce: u64, out: &mut Vec<Output>) {
        if self.status != Status::Normal {
            return;
        }
        let body = Body::RecoveryResponse {
            nonce,
            commit: self.commit,
            head: self.log.head(),
        };
        self.send(from, body, out);
    }

    fn on_recovery_response(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        body: Body,
        out: &mut Vec<Output>,
    ) {
        let Body::RecoveryResponse {
            nonce,
            commit,
            head,
        } = body
        else {
            return;
        };
        if self.status != Status::Recovering || nonce != self.nonce {
            return;
        }
        self.answers[from as usize] = Some((view, commit, head));
        let got: Vec<u64> = self.answers.iter().flatten().map(|a| a.0).collect();
        if got.len() < self.f + 1 {
            return;
        }
        let top = got.iter().copied().max().unwrap_or(0);
        let Some((v, commit, head)) = self.answers[self.primary_of(top) as usize] else {
            return;
        };
        if v != top {
            return;
        }
        // It writes no superblock yet: it is not anchored until it has
        // brought its log into line with the primary's (DX0510).
        self.view = top;
        self.clear_view_state(out);
        self.become_backup(now, out);
        self.primary_commit = commit;
        if let Some(s) = self.sync.as_mut() {
            s.goal = head;
        }
    }

    // ----- Following a log -----

    /// Where a sync starts: the commit point, or below the lowest batch at
    /// or below it whose chain hash is not known, so that the source's
    /// headers can tell it (DX0515).
    fn sync_floor(&self) -> (u64, u64) {
        let mut pos = self.commit;
        if let Some(&first) = self.log.unknown().iter().next()
            && first <= self.commit
        {
            pos = first - 1;
        }
        (pos, self.log.hash_at(pos).unwrap_or(0))
    }

    fn new_sync(&self, source: u16, exact: bool) -> Sync {
        let (floor, hash) = self.sync_floor();
        Sync {
            source,
            exact,
            goal: 0,
            matched: floor,
            shown: floor,
            shown_hash: hash,
            asked: None,
            want: VecDeque::new(),
        }
    }

    fn sync_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.sync.is_none() {
            return;
        }
        self.append_arrived(now, out);
        self.request_wanted(now, out);
        let window = self.cfg.fetch_window;
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        if s.asked.is_none() && s.want.len() < window && s.shown < s.goal {
            let after = s.shown;
            s.asked = Some((after, now));
            let source = s.source;
            self.send(source, Body::HeadersRequest { after }, out);
        }
    }

    /// Appends the wanted batches that have arrived, in order.
    fn append_arrived(&mut self, now: Nanos, out: &mut Vec<Output>) {
        loop {
            let Some(h) = self.sync.as_ref().and_then(|s| s.want.front().copied()) else {
                return;
            };
            let first = h.first.0;
            if !self.arrived.contains_key(&first)
                || !self.room()
                || self.log.len() >= self.cfg.max_batches
            {
                return;
            }
            let head = self.log.head();
            if first != head + 1 || self.log.hash_at(head) != Some(h.parent) {
                self.counters.anomalies += 1;
                return;
            }
            let Some(frame) = self.arrived.remove(&first) else {
                return;
            };
            self.append(h, frame, out);
            let Some(s) = self.sync.as_mut() else {
                return;
            };
            s.want.pop_front();
            s.matched = h.last().0;
            if s.exact {
                self.deadline = self.deadline.max(now + self.cfg.election_timeout);
            }
        }
    }

    /// Asks the source for the first wanted batches not yet here.
    fn request_wanted(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some(s) = &self.sync else {
            return;
        };
        let source = s.source;
        let need: Vec<(u64, u64)> = s
            .want
            .iter()
            .take(self.cfg.fetch_window)
            .filter(|h| {
                !self.arrived.contains_key(&h.first.0) && !self.fetch.contains_key(&h.first.0)
            })
            .map(|h| (h.first.0, h.hash()))
            .collect();
        for (first, hash) in need {
            self.fetch.insert(
                first,
                Fetch {
                    hash,
                    kind: Kind::Append,
                    peer: source,
                    at: now,
                },
            );
            self.send(source, Body::RepairRequest { first, hash }, out);
        }
    }

    fn wanted(&self, h: &BatchHeader) -> bool {
        self.sync.as_ref().is_some_and(|s| {
            s.want
                .iter()
                .any(|w| w.first == h.first && w.hash() == h.hash())
        })
    }

    /// Takes the header of the source's batch that follows what the source
    /// has shown so far. Returns false if it cannot be taken.
    fn take_header(&mut self, h: BatchHeader, out: &mut Vec<Output>) -> bool {
        let first = h.first.0;
        let Some((want_empty, matched)) =
            self.sync.as_ref().map(|s| (s.want.is_empty(), s.matched))
        else {
            return false;
        };
        if want_empty && first <= self.log.head() {
            let Some(i) = self.log.index_starting(first) else {
                self.counters.anomalies += 1;
                return false;
            };
            let e = self.log.get(i);
            if e.last == h.last().0 && e.hash == Some(h.hash()) {
                // The same batch, faulty or not: a faulty one is repaired
                // in place.
                if e.header.is_none() {
                    self.log.learn(i, h.hash(), Some(h));
                }
                self.matched_to(h);
                return true;
            }
            if e.last <= self.commit {
                if e.hash.is_none() && e.last == h.last().0 {
                    // A committed batch whose chain hash was lost: the
                    // source's is the committed one.
                    self.log.learn(i, h.hash(), Some(h));
                    self.matched_to(h);
                    return true;
                }
                // A committed batch that differs from the source's.
                self.counters.anomalies += 1;
                return false;
            }
            // It differs from the source's batch, or cannot be told from
            // it, so it is not committed: the source's log holds every
            // committed batch (DX0515).
            self.truncate(matched, out);
        }
        let Some(s) = self.sync.as_mut() else {
            return false;
        };
        s.want.push_back(h);
        s.shown = h.last().0;
        s.shown_hash = h.hash();
        true
    }

    fn matched_to(&mut self, h: BatchHeader) {
        if let Some(s) = self.sync.as_mut() {
            s.matched = h.last().0;
            s.shown = h.last().0;
            s.shown_hash = h.hash();
        }
    }

    /// A Prepare from the primary: its header extends what the primary has
    /// shown, and its batch is kept for when its turn to be appended comes.
    fn offer(&mut self, h: BatchHeader, frame: Bytes, out: &mut Vec<Output>) {
        let first = h.first.0;
        let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash)) else {
            return;
        };
        if first == shown + 1 {
            if h.parent != shown_hash {
                self.counters.anomalies += 1;
                return;
            }
            if !self.take_header(h, out) {
                return;
            }
            if self.wanted(&h) {
                self.arrived.insert(first, frame);
            }
            self.drain_early(out);
        } else if first > shown + 1 {
            if self.early.len() < self.cfg.pipeline {
                self.early.insert(first, (h, frame));
            }
        } else if self.wanted(&h) {
            self.arrived.insert(first, frame);
        }
    }

    /// Takes the Prepares that arrived ahead of their turn and now follow.
    fn drain_early(&mut self, out: &mut Vec<Output>) {
        while let Some((&first, _)) = self.early.first_key_value() {
            let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash))
            else {
                return;
            };
            if first > shown + 1 {
                return;
            }
            let Some((h, frame)) = self.early.remove(&first) else {
                return;
            };
            if first <= shown {
                if self.wanted(&h) {
                    self.arrived.insert(first, frame);
                }
                continue;
            }
            if h.parent != shown_hash {
                continue;
            }
            if !self.take_header(h, out) {
                return;
            }
            if self.wanted(&h) {
                self.arrived.insert(first, frame);
            }
        }
    }

    fn on_headers(&mut self, now: Nanos, from: u16, view: u64, body: Body, out: &mut Vec<Output>) {
        let Body::Headers {
            normal,
            log_view,
            head,
            head_hash,
            after,
            after_hash,
            headers,
        } = body
        else {
            return;
        };
        let Some(s) = &self.sync else {
            return;
        };
        if from != s.source || view != self.view {
            return;
        }
        if s.exact {
            let Some(inst) = &self.install else {
                return;
            };
            if (log_view, head, head_hash) != (inst.log_view, inst.head, inst.head_hash) {
                return;
            }
        } else {
            if !normal || self.status != Status::Normal {
                return;
            }
            self.last_heard = now;
        }
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        if s.asked.is_some_and(|(a, _)| a == after) {
            s.asked = None;
        }
        if after != s.shown || after_hash != s.shown_hash {
            return;
        }
        if !s.exact {
            s.goal = s.goal.max(head);
        }
        for h in headers {
            let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash))
            else {
                return;
            };
            if h.first.0 != shown + 1 || h.parent != shown_hash || !self.take_header(h, out) {
                break;
            }
        }
        self.drain_early(out);
    }

    fn on_headers_request(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        after: u64,
        out: &mut Vec<Output>,
    ) {
        self.heard_from_new_primary(now, from, view);
        let Some(after_hash) = self.log.hash_at(after) else {
            return;
        };
        let mut headers = Vec::new();
        for i in self.log.index_after(after)..self.log.len() {
            if headers.len() >= self.cfg.headers_per_message {
                break;
            }
            let Some(h) = self.log.get(i).header else {
                break;
            };
            headers.push(h);
        }
        let head = self.log.head();
        let body = Body::Headers {
            normal: self.status == Status::Normal,
            log_view: self.log_view,
            head,
            head_hash: self.log.hash_at(head).unwrap_or(0),
            after,
            after_hash,
            headers,
        };
        self.send(from, body, out);
    }

    // ----- Repair -----

    fn on_repair_request(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        first: u64,
        hash: u64,
        out: &mut Vec<Output>,
    ) {
        self.heard_from_new_primary(now, from, view);
        if let Some((h, frame)) = self.cache.get(&first)
            && *h == hash
        {
            let frame = Some(frame.clone());
            self.send(from, Body::Repair { first, hash, frame }, out);
            return;
        }
        let have = self
            .log
            .starting(first)
            .is_some_and(|e| e.intact && e.hash == Some(hash));
        let cap = self.cfg.fetch_window * self.cfg.replicas as usize;
        if have && self.serving < cap && self.room() {
            self.serving += 1;
            let pending = Pending::Read {
                first,
                serve: Some((from, hash)),
            };
            self.issue(DiskOp::Read { first }, pending, out);
        } else {
            self.send(
                from,
                Body::Repair {
                    first,
                    hash,
                    frame: None,
                },
                out,
            );
        }
    }

    fn on_repair(&mut self, first: u64, hash: u64, frame: Option<Bytes>, out: &mut Vec<Output>) {
        let Some(f) = self.fetch.get(&first) else {
            return;
        };
        // A peer without the batch: the request goes to the next peer when
        // it times out.
        let Some(frame) = frame else {
            return;
        };
        if f.hash != hash || frame.len() > self.cfg.max_batch_bytes {
            return;
        }
        let kind = f.kind;
        let Ok(h) = check_batch(&frame) else {
            return;
        };
        if h.first.0 != first || h.hash() != hash {
            return;
        }
        match kind {
            Kind::Append => {
                self.fetch.remove(&first);
                if self.wanted(&h) {
                    self.arrived.insert(first, frame);
                }
            }
            Kind::Replace => {
                let Some(i) = self.log.index_starting(first) else {
                    self.fetch.remove(&first);
                    return;
                };
                let e = self.log.get(i);
                if e.intact || e.hash != Some(hash) || e.last != h.last().0 {
                    self.fetch.remove(&first);
                    return;
                }
                if !self.room() {
                    return;
                }
                self.fetch.remove(&first);
                self.replace(i, h, frame, out);
            }
        }
    }

    /// Asks peers for faulty batches whose chain hash is known.
    fn request_repairs(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.cfg.replicas < 2 || self.log.faulty().is_empty() {
            return;
        }
        let window = self.cfg.fetch_window;
        let mut busy = self
            .fetch
            .values()
            .filter(|f| f.kind == Kind::Replace)
            .count();
        let mut new = Vec::new();
        for &first in self.log.faulty() {
            if busy >= window {
                break;
            }
            if self.fetch.contains_key(&first) {
                continue;
            }
            if let Some(hash) = self.log.starting(first).and_then(|e| e.hash) {
                new.push((first, hash));
                busy += 1;
            }
        }
        for (first, hash) in new {
            let peer = self.pick_peer();
            self.fetch.insert(
                first,
                Fetch {
                    hash,
                    kind: Kind::Replace,
                    peer,
                    at: now,
                },
            );
            self.send(peer, Body::RepairRequest { first, hash }, out);
        }
    }

    /// Sends again, to the next peer, each request that timed out.
    fn retry_fetches(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.cfg.replicas < 2 {
            return;
        }
        let timeout = self.cfg.request_timeout;
        let due: Vec<u64> = self
            .fetch
            .iter()
            .filter(|(_, f)| now >= f.at + timeout)
            .map(|(&k, _)| k)
            .collect();
        let n = self.cfg.replicas;
        let me = self.cfg.replica;
        for first in due {
            let stale = match self.fetch.get(&first) {
                Some(f) if f.kind == Kind::Replace => !self
                    .log
                    .starting(first)
                    .is_some_and(|e| !e.intact && e.hash == Some(f.hash)),
                Some(_) => false,
                None => continue,
            };
            if stale {
                self.fetch.remove(&first);
                continue;
            }
            let Some(f) = self.fetch.get_mut(&first) else {
                continue;
            };
            let mut p = (f.peer + 1) % n;
            if p == me {
                p = (p + 1) % n;
            }
            f.peer = p;
            f.at = now;
            let hash = f.hash;
            self.send(p, Body::RepairRequest { first, hash }, out);
        }
    }

    /// Reads back the next batch of the log, to find damage while running
    /// (DX0518).
    fn scrub(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.cfg.scrub_interval == 0
            || now < self.next_scrub
            || self.log.len() == 0
            || !self.room()
        {
            return;
        }
        self.next_scrub = now + self.cfg.scrub_interval;
        let mut i = self.log.index_after(self.scrub_after);
        if i >= self.log.len() {
            i = 0;
            self.counters.scrub_passes += 1;
        }
        let e = self.log.get(i);
        self.scrub_after = e.last;
        if e.intact && e.hash.is_some() {
            let first = e.first;
            let pending = Pending::Read { first, serve: None };
            self.issue(DiskOp::Read { first }, pending, out);
        }
    }

    fn read_done(
        &mut self,
        seq: u64,
        first: u64,
        serve: Option<(u16, u64)>,
        bytes: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        if serve.is_none() && self.checking == Some(first) {
            self.checking = None;
        }
        let found = bytes.and_then(|b| check_batch(&b).ok().map(|h| (h, b)));
        if let Some(i) = self.log.index_starting(first) {
            let e = self.log.get(i);
            if e.written < seq && e.intact {
                let good = found
                    .as_ref()
                    .is_some_and(|(h, _)| e.hash == Some(h.hash()) && e.last == h.last().0);
                if !good {
                    self.log.mark_faulty(i);
                    self.counters.found_faulty += 1;
                }
            }
        }
        if let Some((to, hash)) = serve {
            self.serving -= 1;
            let frame = found
                .filter(|(h, _)| h.first.0 == first && h.hash() == hash)
                .map(|(_, b)| b);
            self.send(to, Body::Repair { first, hash, frame }, out);
        }
    }
}
