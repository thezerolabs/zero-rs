//! Combined deterministic single-node and cluster simulator proof suite
//! exercising all eight scoped-kernel capabilities together:
//!
//! 1. `PartitionRule::Prefix` scoping across multiple tenants on shared partitions.
//! 2. Off-key topic publishing (`App::publish`) plus cross-placement-key topic
//!    rejection on both live delivery and WAL catch-up.
//! 3. Per-placement-key AEAD sealing (`zr_seal` v2 context-bound envelopes,
//!    `SealMode::AllScope`, non-self-destroying erasure guards, `KeyRing`
//!    tombstoning) and `Sealed<A>` crash-recovery verification.
//! 4. Cryptographic erasure (`App::erases`) cancelling durable timers, releasing
//!    exclusive placement-keyed blob pins while preserving shared/surviving pins,
//!    and returning `Outcome::ReplyErased` for erased idempotent repeats.
//! 5. Cluster member down past `erase_deadline` (key destroyed via
//!    `ErasureGate`), returning behind `q` via peer snapshot install at or past `q`.
//! 6. Per-member hash-chained archives (`zr_archive::Archive` on `SimDisk`)
//!    with local retention bounds, `MemSecondCopy` upload/eviction, peer/remote
//!    gap backfill, head agreement, `verify_archive`, and offline archive restore
//!    (`Archive::restore_each` + `Replica::with_pending_dir`) converging byte-for-byte.
//! 7. Placement routing with live `App::route_key` overrides, `Refusal::moved`,
//!    `zr_core::placement::Routes`, and bounded TTL exception caching.
//! 8. Subscribe admission control (`App::admit` admitting, clamping via
//!    `Admit::From`, refusing unauthorized/moved callers, and revoking active
//!    callers via `ApplyCtx::end_subscriptions_for`).
//!
//! `ZR_SIM_SEEDS` sets the seed count (default 8; scales cleanly to 10,000),
//! `ZR_SIM_SEED` runs one specific seed, and `ZR_SIM_SKIP` skips leading seeds.

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use zero_rs_sim::{ClusterConfig, ClusterWorld, LogStore, NetFaults, SimConfig, World};
use zr_archive::{
    Archive, ArchiveConfig, CutPolicy, Digest, HeadComparison, MemSecondCopy, SecondCopy,
    SecondCopyKey, compare_heads,
};
use zr_base::Rng;
use zr_blob::MemBlobStore;
use zr_cluster::{DestroyReason, ErasureAction, ErasureGate, ErasurePhase};
use zr_core::placement::{Address, Entry, Member, Routes, Target, USE_CLIENT};
use zr_core::record::RecordView;
use zr_core::{
    Admit, App, ApplyCtx, BlobRef, BlobStore, CodecCtx, CodecError, DecideCtx, DecodeOutcome,
    IdemKey, Log, Lsn, Mark, Nanos, PartitionId, PartitionRule, Partitioner, Place, Position,
    Publish, QueryCtx, Records, Refusal, RefusalCode, RoutingSeed, SnapshotCtx, SnapshotStore,
    StateRead, Timer, Timestamp,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, CatchUpFollower, Core, Delivery, Engine, EngineConfig,
    Follower, Outcome, PENDING_ERASURES_FILE, Replica, SharedBlobStore,
    validate_pending_erasures_file,
};
use zr_io::{Dir, Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_seal::envelope::{
    AadContext, open_snapshot_with_context, open_with_context, seal_snapshot_v2, seal_v2_with_key,
};
use zr_seal::scope::{
    FactRole, GuardError, KeyChoice, SealMode, choose_fact_key, reject_self_destroying_key,
    reject_self_destroying_placement,
};
use zr_seal::{Algorithm, KeyRing, KeyState, NONCE_LEN, NonceSource, Sealed};
use zr_store::MemSnapshotStore;
use zr_testkit::MemLog;
use zr_wal::{Wal, WalConfig};

const PART: PartitionId = 0;
const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;
const DEFAULT_SEEDS: u64 = 8;

/// Surviving deployment key used for erasure facts, cross-scope/control facts,
/// control replies, and partition snapshots. Distinct from every per-scope key.
const DEPLOYMENT_KEY_ID: u32 = 1;

/// Four tenants sharing partitions under `PartitionRule::prefix(b':', 1)`.
const TENANTS: [&[u8]; 4] = [b"t0", b"t1", b"t2", b"t3"];
const TENANT_KEY_IDS: [u32; 4] = [100, 101, 102, 103];

type TopicItem = (Vec<u8>, Vec<u8>);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-sim-scoped-proof-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_items(out: &mut Vec<u8>, items: &[TopicItem]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (topic, body) in items {
        put_bytes(out, topic);
        put_bytes(out, body);
    }
}

fn take_u8(rest: &mut &[u8]) -> Result<u8, CodecError> {
    let (&b, tail) = rest
        .split_first()
        .ok_or_else(|| CodecError::new("truncated u8"))?;
    *rest = tail;
    Ok(b)
}

fn take_u32(rest: &mut &[u8]) -> Result<u32, CodecError> {
    if rest.len() < 4 {
        return Err(CodecError::new("truncated u32"));
    }
    let (head, tail) = rest.split_at(4);
    *rest = tail;
    Ok(u32::from_le_bytes(head.try_into().unwrap()))
}

fn take_u64(rest: &mut &[u8]) -> Result<u64, CodecError> {
    if rest.len() < 8 {
        return Err(CodecError::new("truncated u64"));
    }
    let (head, tail) = rest.split_at(8);
    *rest = tail;
    Ok(u64::from_le_bytes(head.try_into().unwrap()))
}

fn take_bytes(rest: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
    let len = take_u32(rest)? as usize;
    if rest.len() < len {
        return Err(CodecError::new("truncated bytes"));
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head.to_vec())
}

fn take_items(rest: &mut &[u8]) -> Result<Vec<TopicItem>, CodecError> {
    let count = take_u32(rest)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let topic = take_bytes(rest)?;
        let body = take_bytes(rest)?;
        out.push((topic, body));
    }
    Ok(out)
}

fn tenant_key(tenant: &[u8], suffix: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(tenant.len() + 1 + suffix.len());
    key.extend_from_slice(tenant);
    key.push(b':');
    key.extend_from_slice(suffix.as_bytes());
    key
}

// ---------------------------------------------------------------------------
// ScopedProofApp: multi-tenant application exercising all 8 capabilities
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopedCmd {
    Write {
        value: u64,
        topics: Vec<TopicItem>,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    GrantMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
    },
    RevokeMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
        items: Vec<TopicItem>,
    },
    ClampCaller {
        pk: Vec<u8>,
        caller: Vec<u8>,
        from: Lsn,
    },
    MoveScope {
        pk: Vec<u8>,
        target: PartitionId,
        items: Vec<TopicItem>,
    },
    EraseScope {
        pk: Vec<u8>,
    },
    TimerFired {
        id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopedFact {
    Written {
        value: u64,
        topics: Vec<TopicItem>,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    MemberGranted {
        pk: Vec<u8>,
        caller: Vec<u8>,
    },
    MemberRevoked {
        pk: Vec<u8>,
        caller: Vec<u8>,
        items: Vec<TopicItem>,
    },
    CallerClamped {
        pk: Vec<u8>,
        caller: Vec<u8>,
        from: Lsn,
    },
    ScopeMoved {
        pk: Vec<u8>,
        target: PartitionId,
        items: Vec<TopicItem>,
    },
    ScopeErased {
        pk: Vec<u8>,
    },
    TimerApplied {
        id: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopedReply {
    /// Reply sealed under the command's per-placement-key encryption key so
    /// cryptographic erasure turns repeats into `Outcome::ReplyErased`.
    ScopeLocal(u64),
    /// Reply sealed under the surviving deployment key (membership, routing,
    /// erasure, and timer control commands).
    Control(u64),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScopedState {
    values: BTreeMap<Vec<u8>, u64>,
    fired_timers: BTreeMap<Vec<u8>, Vec<u64>>,
    guarded: BTreeSet<Vec<u8>>,
    members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    clamps: BTreeMap<(Vec<u8>, Vec<u8>), Lsn>,
    moved: BTreeMap<Vec<u8>, PartitionId>,
    erased_scopes: BTreeSet<Vec<u8>>,
}

#[derive(Clone)]
struct ScopedProofApp {
    rule: PartitionRule,
    route_overrides: Arc<RwLock<BTreeMap<Vec<u8>, PartitionId>>>,
}

impl ScopedProofApp {
    fn new(rule: PartitionRule) -> ScopedProofApp {
        ScopedProofApp {
            rule,
            route_overrides: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    fn set_route_override(&self, pk: &[u8], partition: PartitionId) {
        self.route_overrides
            .write()
            .expect("route_overrides write lock")
            .insert(pk.to_vec(), partition);
    }

    fn clear_route_override(&self, pk: &[u8]) {
        self.route_overrides
            .write()
            .expect("route_overrides write lock")
            .remove(pk);
    }

    fn pk<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        self.rule.placement_key(key).unwrap_or(key)
    }
}

impl App for ScopedProofApp {
    type Command = ScopedCmd;
    type Query = ();
    type Fact = ScopedFact;
    type Reply = ScopedReply;
    type Answer = Option<u64>;
    type Rejection = ();
    type State = ScopedState;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, _partition: PartitionId) -> ScopedState {
        ScopedState::default()
    }

    fn decide(
        &self,
        _state: &ScopedState,
        command: &ScopedCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<ScopedFact>,
    ) -> Result<ScopedReply, ()> {
        match command {
            ScopedCmd::Write {
                value,
                topics,
                blobs,
                timer,
            } => {
                facts.push(ScopedFact::Written {
                    value: *value,
                    topics: topics.clone(),
                    blobs: blobs.clone(),
                    timer: *timer,
                });
                Ok(ScopedReply::ScopeLocal(*value))
            }
            ScopedCmd::GrantMember { pk, caller } => {
                facts.push(ScopedFact::MemberGranted {
                    pk: pk.clone(),
                    caller: caller.clone(),
                });
                Ok(ScopedReply::Control(1))
            }
            ScopedCmd::RevokeMember { pk, caller, items } => {
                facts.push(ScopedFact::MemberRevoked {
                    pk: pk.clone(),
                    caller: caller.clone(),
                    items: items.clone(),
                });
                Ok(ScopedReply::Control(2))
            }
            ScopedCmd::ClampCaller { pk, caller, from } => {
                facts.push(ScopedFact::CallerClamped {
                    pk: pk.clone(),
                    caller: caller.clone(),
                    from: *from,
                });
                Ok(ScopedReply::Control(3))
            }
            ScopedCmd::MoveScope { pk, target, items } => {
                facts.push(ScopedFact::ScopeMoved {
                    pk: pk.clone(),
                    target: *target,
                    items: items.clone(),
                });
                Ok(ScopedReply::Control(u64::from(*target)))
            }
            ScopedCmd::EraseScope { pk } => {
                facts.push(ScopedFact::ScopeErased { pk: pk.clone() });
                Ok(ScopedReply::Control(0))
            }
            ScopedCmd::TimerFired { id } => {
                facts.push(ScopedFact::TimerApplied { id: *id });
                Ok(ScopedReply::Control(*id))
            }
        }
    }

    fn apply(&self, state: &mut ScopedState, fact: &ScopedFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            ScopedFact::Written { value, timer, .. } => {
                state.values.insert(ctx.key.to_vec(), *value);
                if let Some((id, due)) = *timer {
                    ctx.timers
                        .set(Timer::new(id, due, ctx.key.to_vec(), b"tick".to_vec()));
                }
            }
            ScopedFact::MemberGranted { pk, caller } => {
                state.guarded.insert(pk.clone());
                state.moved.remove(pk);
                state
                    .members
                    .entry(pk.clone())
                    .or_default()
                    .insert(caller.clone());
            }
            ScopedFact::MemberRevoked { pk, caller, .. } => {
                state.guarded.insert(pk.clone());
                if let Some(members) = state.members.get_mut(pk) {
                    members.remove(caller);
                }
                ctx.end_subscriptions_for(
                    pk,
                    caller,
                    Refusal::new(RefusalCode::Forbidden, "caller revoked"),
                );
            }
            ScopedFact::CallerClamped { pk, caller, from } => {
                state.clamps.insert((pk.clone(), caller.clone()), *from);
            }
            ScopedFact::ScopeMoved { pk, target, .. } => {
                state.moved.insert(pk.clone(), *target);
                ctx.end_subscriptions(pk, Refusal::moved(Some(*target), "scope moved"));
            }
            ScopedFact::ScopeErased { pk } => {
                state
                    .values
                    .retain(|k, _| self.rule.placement_key(k).ok() != Some(pk.as_slice()));
                state
                    .fired_timers
                    .retain(|k, _| self.rule.placement_key(k).ok() != Some(pk.as_slice()));
                state.erased_scopes.insert(pk.clone());
                ctx.end_subscriptions(pk, Refusal::new(RefusalCode::Forbidden, "scope erased"));
            }
            ScopedFact::TimerApplied { id } => {
                state
                    .fired_timers
                    .entry(ctx.key.to_vec())
                    .or_default()
                    .push(*id);
            }
        }
    }

    fn on_timer(&self, _state: &ScopedState, timer: &Timer) -> Option<ScopedCmd> {
        Some(ScopedCmd::TimerFired { id: timer.id })
    }

    fn query(&self, state: &ScopedState, _query: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
        state.values.get(ctx.key).copied()
    }

    fn publish(&self, _key: &[u8], fact: &ScopedFact, out: &mut Publish<'_>) {
        let items = match fact {
            ScopedFact::Written { topics, .. } => topics.as_slice(),
            ScopedFact::MemberRevoked { items, .. } | ScopedFact::ScopeMoved { items, .. } => {
                items.as_slice()
            }
            ScopedFact::MemberGranted { .. }
            | ScopedFact::CallerClamped { .. }
            | ScopedFact::ScopeErased { .. }
            | ScopedFact::TimerApplied { .. } => &[],
        };
        for (topic, body) in items {
            out.push(topic, body);
        }
    }

    fn blob_refs(&self, fact: &ScopedFact, out: &mut Vec<BlobRef>) {
        if let ScopedFact::Written { blobs, .. } = fact {
            out.extend_from_slice(blobs);
        }
    }

    fn erases<'a>(&self, fact: &'a ScopedFact) -> Option<&'a [u8]> {
        match fact {
            ScopedFact::ScopeErased { pk } => Some(pk.as_slice()),
            _ => None,
        }
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.route_overrides
            .read()
            .expect("route_overrides read lock")
            .get(placement_key)
            .copied()
    }

    fn admit(
        &self,
        state: &ScopedState,
        key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        let pk = self.pk(key);
        if let Some(&target) = state.moved.get(pk) {
            return Admit::Refuse(Refusal::moved(Some(target), "scope moved"));
        }
        if state.guarded.contains(pk) {
            let allowed = state
                .members
                .get(pk)
                .is_some_and(|members| members.contains(caller));
            if !allowed {
                return Admit::Refuse(Refusal::new(RefusalCode::Forbidden, "not a member"));
            }
        }
        if let Some(&from) = state.clamps.get(&(pk.to_vec(), caller.to_vec())) {
            return Admit::From(from);
        }
        Admit::Yes
    }

    fn encode_fact(&self, fact: &ScopedFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            ScopedFact::Written {
                value,
                topics,
                blobs,
                timer,
            } => {
                out.push(1);
                out.extend_from_slice(&value.to_le_bytes());
                put_items(out, topics);
                out.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
                for blob in blobs {
                    out.extend_from_slice(&blob.hash);
                    out.extend_from_slice(&blob.len.to_le_bytes());
                }
                match timer {
                    Some((id, due)) => {
                        out.push(1);
                        out.extend_from_slice(&id.to_le_bytes());
                        out.extend_from_slice(&due.0.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            ScopedFact::MemberGranted { pk, caller } => {
                out.push(2);
                put_bytes(out, pk);
                put_bytes(out, caller);
            }
            ScopedFact::MemberRevoked { pk, caller, items } => {
                out.push(3);
                put_bytes(out, pk);
                put_bytes(out, caller);
                put_items(out, items);
            }
            ScopedFact::CallerClamped { pk, caller, from } => {
                out.push(4);
                put_bytes(out, pk);
                put_bytes(out, caller);
                out.extend_from_slice(&from.0.to_le_bytes());
            }
            ScopedFact::ScopeMoved { pk, target, items } => {
                out.push(5);
                put_bytes(out, pk);
                out.extend_from_slice(&target.to_le_bytes());
                put_items(out, items);
            }
            ScopedFact::ScopeErased { pk } => {
                out.push(6);
                put_bytes(out, pk);
            }
            ScopedFact::TimerApplied { id } => {
                out.push(7);
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        mut rest: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<ScopedFact>, CodecError> {
        let tag = take_u8(&mut rest)?;
        let fact = match tag {
            1 => {
                let value = take_u64(&mut rest)?;
                let topics = take_items(&mut rest)?;
                let nblobs = take_u32(&mut rest)? as usize;
                let mut blobs = Vec::with_capacity(nblobs);
                for _ in 0..nblobs {
                    if rest.len() < 40 {
                        return Err(CodecError::new("truncated blob ref"));
                    }
                    let hash: [u8; 32] = rest[..32].try_into().unwrap();
                    let len = u64::from_le_bytes(rest[32..40].try_into().unwrap());
                    rest = &rest[40..];
                    blobs.push(BlobRef { hash, len });
                }
                let has_timer = take_u8(&mut rest)?;
                let timer = if has_timer == 1 {
                    let id = take_u64(&mut rest)?;
                    let due = take_u64(&mut rest)?;
                    Some((id, Timestamp(due)))
                } else {
                    None
                };
                ScopedFact::Written {
                    value,
                    topics,
                    blobs,
                    timer,
                }
            }
            2 => ScopedFact::MemberGranted {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
            },
            3 => ScopedFact::MemberRevoked {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
                items: take_items(&mut rest)?,
            },
            4 => ScopedFact::CallerClamped {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
                from: Lsn(take_u64(&mut rest)?),
            },
            5 => ScopedFact::ScopeMoved {
                pk: take_bytes(&mut rest)?,
                target: take_u32(&mut rest)?,
                items: take_items(&mut rest)?,
            },
            6 => ScopedFact::ScopeErased {
                pk: take_bytes(&mut rest)?,
            },
            7 => ScopedFact::TimerApplied {
                id: take_u64(&mut rest)?,
            },
            other => return Err(CodecError::new(format!("unknown fact tag {other}"))),
        };
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes in fact"));
        }
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, reply: &ScopedReply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match reply {
            ScopedReply::ScopeLocal(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            ScopedReply::Control(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }

    fn decode_reply(
        &self,
        mut rest: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<ScopedReply>, CodecError> {
        let tag = take_u8(&mut rest)?;
        let val = take_u64(&mut rest)?;
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes in reply"));
        }
        let reply = match tag {
            1 => ScopedReply::ScopeLocal(val),
            2 => ScopedReply::Control(val),
            other => return Err(CodecError::new(format!("unknown reply tag {other}"))),
        };
        Ok(DecodeOutcome::Value(reply))
    }

    fn snapshot(&self, state: &ScopedState, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.values.len() as u32).to_le_bytes());
        for (k, v) in &state.values {
            put_bytes(out, k);
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(state.fired_timers.len() as u32).to_le_bytes());
        for (k, ids) in &state.fired_timers {
            put_bytes(out, k);
            out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
            for id in ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        out.extend_from_slice(&(state.guarded.len() as u32).to_le_bytes());
        for pk in &state.guarded {
            put_bytes(out, pk);
        }
        out.extend_from_slice(&(state.members.len() as u32).to_le_bytes());
        for (pk, callers) in &state.members {
            put_bytes(out, pk);
            out.extend_from_slice(&(callers.len() as u32).to_le_bytes());
            for caller in callers {
                put_bytes(out, caller);
            }
        }
        out.extend_from_slice(&(state.clamps.len() as u32).to_le_bytes());
        for ((pk, caller), from) in &state.clamps {
            put_bytes(out, pk);
            put_bytes(out, caller);
            out.extend_from_slice(&from.0.to_le_bytes());
        }
        out.extend_from_slice(&(state.moved.len() as u32).to_le_bytes());
        for (pk, target) in &state.moved {
            put_bytes(out, pk);
            out.extend_from_slice(&target.to_le_bytes());
        }
        out.extend_from_slice(&(state.erased_scopes.len() as u32).to_le_bytes());
        for pk in &state.erased_scopes {
            put_bytes(out, pk);
        }
        true
    }

    fn restore(&self, mut rest: &[u8], _ctx: SnapshotCtx) -> Result<ScopedState, CodecError> {
        let mut state = ScopedState::default();
        let n_values = take_u32(&mut rest)? as usize;
        for _ in 0..n_values {
            let k = take_bytes(&mut rest)?;
            let v = take_u64(&mut rest)?;
            state.values.insert(k, v);
        }
        let n_fired = take_u32(&mut rest)? as usize;
        for _ in 0..n_fired {
            let k = take_bytes(&mut rest)?;
            let n_ids = take_u32(&mut rest)? as usize;
            let mut ids = Vec::with_capacity(n_ids);
            for _ in 0..n_ids {
                ids.push(take_u64(&mut rest)?);
            }
            state.fired_timers.insert(k, ids);
        }
        let n_guarded = take_u32(&mut rest)? as usize;
        for _ in 0..n_guarded {
            state.guarded.insert(take_bytes(&mut rest)?);
        }
        let n_members = take_u32(&mut rest)? as usize;
        for _ in 0..n_members {
            let pk = take_bytes(&mut rest)?;
            let n_callers = take_u32(&mut rest)? as usize;
            let mut callers = BTreeSet::new();
            for _ in 0..n_callers {
                callers.insert(take_bytes(&mut rest)?);
            }
            state.members.insert(pk, callers);
        }
        let n_clamps = take_u32(&mut rest)? as usize;
        for _ in 0..n_clamps {
            let pk = take_bytes(&mut rest)?;
            let caller = take_bytes(&mut rest)?;
            let from = Lsn(take_u64(&mut rest)?);
            state.clamps.insert((pk, caller), from);
        }
        let n_moved = take_u32(&mut rest)? as usize;
        for _ in 0..n_moved {
            let pk = take_bytes(&mut rest)?;
            let target = take_u32(&mut rest)?;
            state.moved.insert(pk, target);
        }
        let n_erased = take_u32(&mut rest)? as usize;
        for _ in 0..n_erased {
            state.erased_scopes.insert(take_bytes(&mut rest)?);
        }
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes in snapshot"));
        }
        Ok(state)
    }
}

// ---------------------------------------------------------------------------
// ScopeSealed: per-placement-key AEAD sealing wrapper built on zr_seal v2
// ---------------------------------------------------------------------------

/// Deterministic counter-based [`NonceSource`] for test sealing.
///
/// The top two bits of nonce byte 0 partition the 96-bit nonce space into
/// strictly disjoint domains under any shared key:
/// - `0x00` (`00xxxxxx`): per-fact nonces from `TestCounterNonces`
/// - `0x40` (`01xxxxxx`): per-`(partition, lsn)` deterministic reply nonces
/// - `0x80` (`10xxxxxx`): per-`(partition, lsn)` deterministic snapshot nonces
struct TestCounterNonces {
    prefix: [u8; 4],
    start: u64,
    issued: AtomicU64,
}

impl TestCounterNonces {
    fn new(seed: [u8; NONCE_LEN]) -> TestCounterNonces {
        let prefix = [seed[0] & 0x3F, seed[1], seed[2], seed[3]];
        let start = u64::from_be_bytes(seed[4..12].try_into().unwrap());
        TestCounterNonces {
            prefix,
            start,
            issued: AtomicU64::new(0),
        }
    }
}

impl NonceSource for TestCounterNonces {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let step = self
            .issued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        let counter = self.start.wrapping_add(step);
        let mut out = [0u8; NONCE_LEN];
        out[0..4].copy_from_slice(&self.prefix);
        out[4..12].copy_from_slice(&counter.to_be_bytes());
        Some(out)
    }
}

/// Deterministic single-use nonce for per-`(partition, lsn)` replies (`0x40`)
/// and snapshots (`0x80`), strictly disjoint from [`TestCounterNonces`] (`0x00`)
/// so snapshots and replies at identical `(partition, lsn)` remain byte-for-byte
/// comparable across replicas and `World::check()`.
struct FixedNonce([u8; NONCE_LEN]);

impl NonceSource for FixedNonce {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        Some(self.0)
    }
}

struct ScopeSealed {
    inner: ScopedProofApp,
    mode: SealMode,
    keys: Arc<RwLock<KeyRing>>,
    scope_keys: BTreeMap<Vec<u8>, u32>,
    nonces: TestCounterNonces,
    domain_prefix: [u8; 3],
}

impl ScopeSealed {
    fn new(
        inner: ScopedProofApp,
        keys: Arc<RwLock<KeyRing>>,
        scope_keys: BTreeMap<Vec<u8>, u32>,
        seed: u64,
    ) -> ScopeSealed {
        let mut rng = Rng::new(seed ^ 0x5ea1_5c00_e000_0001);
        let lo = rng.next_u64().to_le_bytes();
        let hi = rng.next_u64().to_le_bytes();
        let mut nonce_seed = [0u8; NONCE_LEN];
        nonce_seed[0] = lo[0] & 0x3F;
        nonce_seed[1..4].copy_from_slice(&lo[1..4]);
        nonce_seed[4..12].copy_from_slice(&hi);
        let domain_prefix = [lo[5], lo[6], lo[7]];
        ScopeSealed {
            inner,
            mode: SealMode::AllScope {
                deployment_key: DEPLOYMENT_KEY_ID,
            },
            keys,
            scope_keys,
            nonces: TestCounterNonces::new(nonce_seed),
            domain_prefix,
        }
    }

    fn key_for_scope(&self, pk: &[u8]) -> Option<u32> {
        self.scope_keys.get(pk).copied()
    }

    fn reply_nonce(&self, ctx: &CodecCtx<'_>) -> FixedNonce {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = 0x40 | ((ctx.partition as u8) & 0x3F);
        nonce[1..4].copy_from_slice(&self.domain_prefix);
        nonce[4..12].copy_from_slice(&ctx.position.lsn.0.to_be_bytes());
        FixedNonce(nonce)
    }

    fn snapshot_nonce(&self, ctx: SnapshotCtx) -> FixedNonce {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = 0x80 | ((ctx.partition as u8) & 0x3F);
        nonce[1..4].copy_from_slice(&self.domain_prefix);
        nonce[4..12].copy_from_slice(&ctx.position.lsn.0.to_be_bytes());
        FixedNonce(nonce)
    }
}

impl App for ScopeSealed {
    type Command = ScopedCmd;
    type Query = ();
    type Fact = ScopedFact;
    type Reply = ScopedReply;
    type Answer = Option<u64>;
    type Rejection = ();
    type State = ScopedState;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, partition: PartitionId) -> ScopedState {
        self.inner.init(partition)
    }

    fn decide(
        &self,
        state: &ScopedState,
        command: &ScopedCmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<ScopedFact>,
    ) -> Result<ScopedReply, ()> {
        self.inner.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut ScopedState, fact: &ScopedFact, ctx: &mut ApplyCtx<'_>) {
        self.inner.apply(state, fact, ctx);
    }

    fn on_timer(&self, state: &ScopedState, timer: &Timer) -> Option<ScopedCmd> {
        self.inner.on_timer(state, timer)
    }

    fn query(&self, state: &ScopedState, query: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
        self.inner.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &ScopedFact, out: &mut Publish<'_>) {
        self.inner.publish(key, fact, out);
    }

    fn blob_refs(&self, fact: &ScopedFact, out: &mut Vec<BlobRef>) {
        self.inner.blob_refs(fact, out);
    }

    fn erases<'a>(&self, fact: &'a ScopedFact) -> Option<&'a [u8]> {
        self.inner.erases(fact)
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.inner.route_key(placement_key)
    }

    fn admit(
        &self,
        state: &ScopedState,
        key: &[u8],
        caller: &[u8],
        after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        self.inner.admit(state, key, caller, after, store)
    }

    fn encode_fact(&self, fact: &ScopedFact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let cmd_pk = self.inner.pk(ctx.key);
        let scope_key = self.key_for_scope(cmd_pk);
        let role = match fact {
            ScopedFact::Written { .. } | ScopedFact::TimerApplied { .. } => FactRole::ScopeLocal,
            ScopedFact::ScopeErased { pk } => FactRole::Erasure {
                erased_scope_key: self.key_for_scope(pk),
            },
            ScopedFact::MemberGranted { .. }
            | ScopedFact::MemberRevoked { .. }
            | ScopedFact::CallerClamped { .. }
            | ScopedFact::ScopeMoved { .. } => FactRole::CrossScope,
        };
        let choice = choose_fact_key(self.mode, scope_key, role)
            .expect("all-scope key selection must succeed");
        if let ScopedFact::ScopeErased { pk } = fact {
            reject_self_destroying_key(choice, self.key_for_scope(pk))
                .expect("erasure fact must never use its own destroyed key");
            reject_self_destroying_placement(pk, b"__deployment__")
                .expect("deployment key is distinct from erased placement key");
        }
        let KeyChoice::Key(key_id) = choice else {
            panic!("AllScope mode always selects a key");
        };
        let mut plain = Vec::new();
        self.inner.encode_fact(fact, ctx, &mut plain);
        let ring = self.keys.read().expect("key ring read lock");
        seal_v2_with_key(
            &*ring,
            key_id,
            &self.nonces,
            AadContext::Fact(*ctx),
            &plain,
            out,
        )
        .expect("seal v2 fact");
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<ScopedFact>, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        match open_with_context(&*ring, AadContext::Fact(*ctx), bytes)
            .map_err(|err| CodecError::new(err.to_string()))?
        {
            DecodeOutcome::Value(plain) => self.inner.decode_fact(&plain, ctx),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unexpected decode outcome for fact")),
        }
    }

    fn encode_reply(&self, reply: &ScopedReply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let key_id = match reply {
            ScopedReply::ScopeLocal(_) => self
                .key_for_scope(self.inner.pk(ctx.key))
                .unwrap_or(DEPLOYMENT_KEY_ID),
            ScopedReply::Control(_) => DEPLOYMENT_KEY_ID,
        };
        let mut plain = Vec::new();
        self.inner.encode_reply(reply, ctx, &mut plain);
        let ring = self.keys.read().expect("key ring read lock");
        let nonce = self.reply_nonce(ctx);
        seal_v2_with_key(&*ring, key_id, &nonce, AadContext::Reply(*ctx), &plain, out)
            .expect("seal v2 reply");
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<ScopedReply>, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        match open_with_context(&*ring, AadContext::Reply(*ctx), bytes)
            .map_err(|err| CodecError::new(err.to_string()))?
        {
            DecodeOutcome::Value(plain) => self.inner.decode_reply(&plain, ctx),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unexpected decode outcome for reply")),
        }
    }

    fn encode_client_reply(&self, reply: &ScopedReply, out: &mut Vec<u8>) {
        self.inner.encode_client_reply(reply, out);
    }

    fn snapshot(&self, state: &ScopedState, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        let mut plain = Vec::new();
        if !self.inner.snapshot(state, ctx, &mut plain) {
            return false;
        }
        let ring = self.keys.read().expect("key ring read lock");
        let nonce = self.snapshot_nonce(ctx);
        seal_snapshot_v2(&*ring, &nonce, ctx, &plain, out).is_ok()
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<ScopedState, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        let plain = open_snapshot_with_context(&*ring, ctx, bytes)
            .map_err(|err| CodecError::new(err.to_string()))?;
        self.inner.restore(&plain, ctx)
    }
}

/// Minimal snapshot-free application wrapped in `zr_seal::Sealed<A>` to prove
/// `Sealed` survives single-node `World` crash/restart recovery cleanly.
#[derive(Clone)]
struct SealedWorldInner;

impl App for SealedWorldInner {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = BTreeMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        BTreeMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        facts.push(*command);
        Ok(*command)
    }

    fn apply(&self, state: &mut Self::State, fact: &u64, ctx: &mut ApplyCtx<'_>) {
        *state.entry(ctx.key.to_vec()).or_insert(0) += *fact;
    }

    fn query(&self, state: &Self::State, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8-byte u64 fact"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8-byte u64 reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
}

// ---------------------------------------------------------------------------
// Bounded TTL placement-exception router combining Partitioner + Routes
// ---------------------------------------------------------------------------

struct ExceptionEntry {
    partition: PartitionId,
    expires_at: Nanos,
    seq: u64,
}

struct SimExceptionRouter {
    partitioner: Partitioner,
    routes: Routes,
    exceptions: BTreeMap<Vec<u8>, ExceptionEntry>,
    max_entries: usize,
    ttl: Nanos,
    seq: u64,
}

impl SimExceptionRouter {
    fn new(
        partitions: u32,
        rule: PartitionRule,
        seed: u64,
        max_entries: usize,
        ttl: Nanos,
    ) -> Self {
        let mut seed_bytes = [0u8; 16];
        seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
        seed_bytes[8..].copy_from_slice(&(seed ^ 0xA5A5_5A5A_1234_5678).to_le_bytes());
        let partitioner = Partitioner::new(partitions, RoutingSeed::from_bytes(seed_bytes))
            .with_rule(rule)
            .expect("valid partition rule");
        let mut routes = Routes::new(partitions, vec!["10.0.0.10:7000".to_owned()]);
        for p in 0..partitions {
            let leader = (p % 3) as u16;
            let members = (0..3u16)
                .map(|n| {
                    let addr = Address::new(USE_CLIENT, &format!("10.0.0.{}:7000", 10 + n))
                        .expect("valid address");
                    Member::new(n, 1, vec![addr]).expect("valid member")
                })
                .collect();
            let entry =
                Entry::new(p, 1, 1, Some(1), Some(leader), members).expect("valid placement entry");
            routes.learn(&entry, true);
        }
        SimExceptionRouter {
            partitioner,
            routes,
            exceptions: BTreeMap::new(),
            max_entries,
            ttl,
            seq: 0,
        }
    }

    fn resolve(&mut self, app: &ScopedProofApp, key: &[u8], now: Nanos) -> (PartitionId, String) {
        let pk = self.partitioner.rule().placement_key(key).unwrap_or(key);
        let cached = self
            .exceptions
            .get(pk)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.partition);
        if cached.is_none() {
            self.exceptions.remove(pk);
        }
        let partition = cached.unwrap_or_else(|| {
            self.partitioner
                .route_for(app, key)
                .expect("valid prefixed routing key")
        });
        let addr = match self.routes.target(partition) {
            Target::Leader(_, a) | Target::Member(_, a) | Target::Answered(a) | Target::Seed(a) => {
                a.to_owned()
            }
            _ => String::new(),
        };
        (partition, addr)
    }

    fn observe_moved(&mut self, key: &[u8], refusal: &Refusal, now: Nanos) -> bool {
        if refusal.code != RefusalCode::Moved {
            return false;
        }
        let Some(target) = refusal.partition else {
            return false;
        };
        let pk = self
            .partitioner
            .rule()
            .placement_key(key)
            .unwrap_or(key)
            .to_vec();
        if !self.exceptions.contains_key(&pk)
            && self.exceptions.len() >= self.max_entries
            && let Some(oldest_key) = self
                .exceptions
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
        {
            self.exceptions.remove(&oldest_key);
        }
        self.seq = self.seq.saturating_add(1);
        self.exceptions.insert(
            pk,
            ExceptionEntry {
                partition: target,
                expires_at: now.saturating_add(self.ttl),
                seq: self.seq,
            },
        );
        true
    }

    fn fail_leader(&mut self, partition: PartitionId) -> Option<String> {
        let leader = self.routes.route(partition)?.leader()?;
        let addr = self.routes.address(leader)?.to_owned();
        self.routes.failed(partition, Some(leader), &addr);
        match self.routes.target(partition) {
            Target::Member(_, next) | Target::Leader(_, next) => Some(next.to_owned()),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic key derivation & simulation helpers
// ---------------------------------------------------------------------------

fn derive_key_bytes(seed: u64, key_id: u32) -> [u8; 32] {
    let mut rng = Rng::new(seed ^ (u64::from(key_id).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
    let mut out = [0u8; 32];
    for chunk in out.as_chunks_mut::<8>().0 {
        *chunk = rng.next_u64().to_le_bytes();
    }
    out
}

fn build_key_ring(seed: u64) -> (KeyRing, BTreeMap<Vec<u8>, u32>) {
    let deploy_bytes = derive_key_bytes(seed, DEPLOYMENT_KEY_ID);
    let mut ring = KeyRing::new(DEPLOYMENT_KEY_ID, Algorithm::Aes256Gcm, &deploy_bytes)
        .expect("create deployment key ring");
    let mut scope_keys = BTreeMap::new();
    for (idx, (&tenant, &key_id)) in TENANTS.iter().zip(TENANT_KEY_IDS.iter()).enumerate() {
        let alg = if idx.is_multiple_of(2) {
            Algorithm::Aes256Gcm
        } else {
            Algorithm::ChaCha20Poly1305
        };
        let bytes = derive_key_bytes(seed, key_id);
        ring.add(key_id, alg, &bytes).expect("add tenant key");
        scope_keys.insert(tenant.to_vec(), key_id);
    }
    (ring, scope_keys)
}

fn stage_blob(store: &mut MemBlobStore, payload: &[u8]) -> BlobRef {
    let id = store.begin().expect("begin blob");
    store.write(id, payload).expect("write blob");
    store
        .finish_staged(id, Timestamp(1_000_000))
        .expect("finish staged blob")
}

fn shared_blob_store(store: &MemBlobStore) -> SharedBlobStore {
    Arc::new(Mutex::new(Box::new(store.clone()) as Box<dyn BlobStore>))
}

fn append_memlog_records(log: &mut MemLog, records: &[(Lsn, Timestamp, Vec<u8>)]) {
    let mut batch = Records::new();
    for (_lsn, _ts, payload) in records {
        batch.push(payload);
    }
    log.begin_append(&batch).expect("begin_append MemLog");
    let last = log
        .poll_append()
        .expect("MemLog append completes immediately")
        .expect("MemLog append ok");
    assert_eq!(last.0 as usize, records.len());
}

fn drive_sim_engine<A: App>(
    engine: &mut Engine<A, u64, ()>,
    clock: &SimClock,
    max_ticks: usize,
) -> Vec<(u64, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..max_ticks {
        engine.tick();
        while let Some(item) = engine.next_outcome() {
            out.push(item);
        }
        if engine.is_idle() {
            return out;
        }
        clock.advance(250_000);
    }
    panic!("simulated engine did not settle within {max_ticks} ticks");
}

fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(p) = world.primary() {
            return p;
        }
        world.advance(MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

fn wait_commit(world: &mut ClusterWorld, node: usize, target: Lsn, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if world.replica(node).is_some_and(|r| r.commit() >= target) {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "replica {node} did not reach durable commit {target} within {} ms",
        within / MS
    );
}

fn commit_until_lsn(world: &mut ClusterWorld, target: Lsn) -> Lsn {
    loop {
        let p = wait_primary(world, 5_000 * MS);
        let cur = world.replica(p).expect("primary replica").commit();
        if cur >= target {
            return cur;
        }
        match world.write(p) {
            Ok(last) => wait_commit(world, p, last, 5_000 * MS),
            Err(_) => world.advance(5 * MS),
        }
    }
}

fn cluster_cfg(seed: u64) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, 3);
    cfg.net = NetFaults {
        latency: (100_000, 1_500_000),
        drop: (1, 40),
        duplicate: (1, 50),
        hold: (1, 30),
        max_hold: 2 * MS,
    };
    cfg.disk = Faults::default();
    cfg.max_drift_ppm = 50_000;
    cfg.max_offset = 100 * MS;
    cfg.snapshot_every = 8;
    cfg.snapshot_pad = 64;
    cfg.store = LogStore::Batches;
    cfg.tune = |c| {
        c.heartbeat = 20 * MS;
        c.election_timeout = 200 * MS;
        c.scrub_interval = 0;
        c.erase_deadline = 4_000 * MS;
    };
    cfg
}

// ---------------------------------------------------------------------------
// Deterministic summary report (used for exact determinism assertions)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CombinedReport {
    seed: u64,
    victim_tenant: usize,
    world_recoveries: u64,
    world_topic_mismatches: u64,
    live_topic_mismatches: u64,
    catchup_topic_mismatches: u64,
    alice_live_items: usize,
    alice_catchup_items: usize,
    bob_items_before_revoke: usize,
    q_lsn: u64,
    tip_lsn: u64,
    archive_segments: usize,
    archive_evicted: usize,
    archive_restored_records: u64,
    archive_head_digest: Digest,
    snapshot_len: usize,
}

// ---------------------------------------------------------------------------
// Stage A: single-node World verification (ScopedProofApp + Sealed<A>)
// ---------------------------------------------------------------------------

fn run_single_node_world(seed: u64, rule: PartitionRule, victim_idx: usize) -> (u64, u64) {
    let survivor_idx = (victim_idx + 1) % TENANTS.len();
    let victim = TENANTS[victim_idx];
    let survivor = TENANTS[survivor_idx];

    let (ring, scope_keys) = build_key_ring(seed ^ 0xA000);
    let sealed_scoped = ScopeSealed::new(
        ScopedProofApp::new(rule),
        Arc::new(RwLock::new(ring)),
        scope_keys,
        seed ^ 0xA000,
    );
    let cfg = SimConfig {
        seed,
        faults: Faults {
            latency: (100_000, 350_000),
            ..Faults::default()
        },
        engine: EngineConfig {
            partition_rule: rule,
            idem_entries: 64,
            idem_bytes: 1 << 20,
            ..EngineConfig::default()
        },
        snapshot_every: 4,
        ..SimConfig::default()
    };
    let mut world = World::new(sealed_scoped, cfg.clone()).expect("open ScopeSealed World");

    // Subscribe to off-key topics under the same placement keys.
    let mut sub_victim = world.subscribe(&tenant_key(victim, "events"));
    let mut sub_survivor = world.subscribe(&tenant_key(survivor, "events"));
    let _ = world.settle();

    // Commands publishing off-key topics + deliberate cross-placement hijack + timer.
    let mut victim_pushes = 0usize;
    let mut survivor_pushes = 0usize;
    let mut hijack_seen = false;
    let mut total_mismatches = 0u64;
    for step in 0..6u64 {
        let (t, other) = if step.is_multiple_of(2) {
            (victim, survivor)
        } else {
            (survivor, victim)
        };
        let cmd = ScopedCmd::Write {
            value: 10 + step,
            topics: vec![
                (tenant_key(t, "events"), format!("w-{step}").into_bytes()),
                (tenant_key(other, "events"), b"hijack".to_vec()),
            ],
            blobs: Vec::new(),
            timer: (step == 1)
                .then_some((700 + step, Timestamp(1_700_000_000_000_000_000 + 20 * MS))),
        };
        let _ = world.command(
            &tenant_key(t, "acct"),
            Some(IdemKey(u128::from(100 + step))),
            cmd,
        );
        let outcomes = world.settle();
        for (tok, out) in outcomes {
            if let Outcome::Push { body, .. } = out {
                if body.as_ref() == b"hijack" {
                    hijack_seen = true;
                }
                if tok == sub_victim {
                    victim_pushes += 1;
                } else if tok == sub_survivor {
                    survivor_pushes += 1;
                }
            }
        }
        if step == 2 {
            total_mismatches += world.engine().stats().publish_topic_mismatches;
            world.crash().expect("crash ScopeSealed World");
            sub_victim = world.subscribe(&tenant_key(victim, "events"));
            sub_survivor = world.subscribe(&tenant_key(survivor, "events"));
            let _ = world.settle();
        } else if step == 4 {
            total_mismatches += world.engine().stats().publish_topic_mismatches;
            world.restart().expect("restart ScopeSealed World");
            sub_victim = world.subscribe(&tenant_key(victim, "events"));
            sub_survivor = world.subscribe(&tenant_key(survivor, "events"));
            let _ = world.settle();
        }
    }
    total_mismatches += world.engine().stats().publish_topic_mismatches;
    assert!(
        !hijack_seen,
        "cross-placement-key hijack must never deliver"
    );
    assert_eq!(victim_pushes, 3);
    assert_eq!(survivor_pushes, 3);
    let mismatches = total_mismatches;
    assert!(
        mismatches >= 6,
        "expected every cross-placement topic in World to be rejected, got {mismatches}"
    );

    // Advance clock past timer due time and verify firing & World oracle rules.
    let _ = world.advance(50 * MS);
    let _ = world.settle();
    world.check().expect("single-node ScopeSealed World check");
    let recoveries = world.stats().recoveries;

    // Also verify `zr_seal::Sealed<A>` survives crash/restart under `World::check()`.
    let key = derive_key_bytes(seed ^ 0x5151, 9);
    let ring = KeyRing::new(9, Algorithm::Aes256Gcm, &key).expect("sealed world ring");
    let mut nonce_seed = [0u8; NONCE_LEN];
    nonce_seed[..8].copy_from_slice(&seed.to_le_bytes());
    let sealed_app = Sealed::new(SealedWorldInner, ring, nonce_seed);
    let sealed_cfg = SimConfig {
        seed: seed ^ 0xDEAD,
        snapshot_every: 0,
        ..cfg
    };
    let mut sealed_world = World::new(sealed_app, sealed_cfg).expect("open Sealed World");
    for i in 1..=4u64 {
        let _ = sealed_world.command(&tenant_key(survivor, "sealed"), None, i * 10);
        let _ = sealed_world.settle();
        if i == 2 {
            sealed_world.crash().expect("crash Sealed World");
        }
    }
    sealed_world.check().expect("Sealed<A> World check");
    assert_eq!(
        sealed_world
            .engine()
            .state()
            .get(&tenant_key(survivor, "sealed"))
            .copied(),
        Some(100)
    );

    (recoveries, mismatches)
}

// ---------------------------------------------------------------------------
// Stage B + C: combined 8-capability single-node WAL + 3-node cluster + archive
// ---------------------------------------------------------------------------

struct LiveSubSink {
    tok_alice_v: u64,
    tok_alice_s: u64,
    tok_alice_audit: u64,
    tok_bob_s: u64,
    tok_mallory_s: u64,
    tok_moved: u64,
    alice_victim_items: Vec<Vec<u8>>,
    alice_victim_ended: bool,
    alice_live_s: Vec<(Vec<u8>, Vec<u8>)>,
    alice_live_audit: Vec<(Vec<u8>, Vec<u8>)>,
    bob_items: Vec<Vec<u8>>,
    bob_ended: bool,
    moved_items: Vec<Vec<u8>>,
    moved_ended_refusal: Option<Refusal>,
    mallory_pushes: usize,
    hijack_pushes: usize,
}

impl LiveSubSink {
    fn absorb(&mut self, items: Vec<(u64, Outcome<ScopeSealed>)>) {
        for (t, out) in items {
            match out {
                Outcome::Push { key, body, .. } => {
                    if body.as_ref() == b"cross-scope-hijack" {
                        self.hijack_pushes += 1;
                    }
                    if t == self.tok_mallory_s {
                        self.mallory_pushes += 1;
                    } else if t == self.tok_alice_v {
                        assert!(
                            !self.alice_victim_ended,
                            "victim subscriber must receive zero pushes after erasure"
                        );
                        self.alice_victim_items.push(body.to_vec());
                    } else if t == self.tok_alice_s {
                        self.alice_live_s.push((key.to_vec(), body.to_vec()));
                    } else if t == self.tok_alice_audit {
                        self.alice_live_audit.push((key.to_vec(), body.to_vec()));
                    } else if t == self.tok_bob_s {
                        assert!(
                            !self.bob_ended,
                            "bob must receive zero pushes after revocation"
                        );
                        self.bob_items.push(body.to_vec());
                    } else if t == self.tok_moved {
                        assert!(
                            self.moved_ended_refusal.is_none(),
                            "moved subscriber must receive zero pushes after Ended(Moved)"
                        );
                        self.moved_items.push(body.to_vec());
                    }
                }
                Outcome::Ended { refusal, .. } => {
                    if t == self.tok_bob_s {
                        assert_eq!(refusal.code, RefusalCode::Forbidden);
                        self.bob_ended = true;
                    } else if t == self.tok_alice_v {
                        assert_eq!(refusal.code, RefusalCode::Forbidden);
                        self.alice_victim_ended = true;
                    } else if t == self.tok_moved {
                        assert_eq!(refusal.code, RefusalCode::Moved);
                        self.moved_ended_refusal = Some(*refusal);
                    }
                }
                _ => {}
            }
        }
    }
}

struct StageBResult {
    q_lsn: Lsn,
    tip_lsn: Lsn,
    live_mismatches: u64,
    catchup_mismatches: u64,
    alice_live_items: usize,
    alice_catchup_items: usize,
    bob_items_before_revoke: usize,
    records: Vec<(Lsn, Timestamp, Vec<u8>)>,
    snap_at_tip: Vec<u8>,
    tombstoned_ring: KeyRing,
    scope_keys: BTreeMap<Vec<u8>, u32>,
}

fn run_stage_b(seed: u64, rule: PartitionRule, victim_idx: usize) -> StageBResult {
    let survivor_idx = (victim_idx + 1) % TENANTS.len();
    let moved_idx = (victim_idx + 2) % TENANTS.len();
    let victim = TENANTS[victim_idx];
    let survivor = TENANTS[survivor_idx];
    let moved = TENANTS[moved_idx];
    let victim_key_id = TENANT_KEY_IDS[victim_idx];

    let (ring_initial, scope_keys) = build_key_ring(seed);
    let ring_with_key = ring_initial.clone();
    let live_ring = Arc::new(RwLock::new(ring_initial));

    let inner = ScopedProofApp::new(rule);
    let app = Arc::new(ScopeSealed::new(
        inner.clone(),
        Arc::clone(&live_ring),
        scope_keys.clone(),
        seed,
    ));

    // Real WAL on SimDisk with deterministic disk latency.
    let clock = SimClock::new(1_000_000);
    let disk = SimDisk::new(seed ^ 0xB000, clock.clone());
    disk.set_faults(Faults {
        latency: (150_000, 500_000),
        ..Faults::default()
    });
    let wal = Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
    )
    .expect("open Stage B WAL");
    let wal_reader_catchup = wal.reader().expect("catch-up WAL reader");
    let mut wal_reader_archive = wal.reader().expect("archive WAL reader");

    // Stage 3 placement-keyed blobs: victim-only, shared, survivor-only.
    let mut blobs_src = MemBlobStore::new();
    let b_victim_only = stage_blob(&mut blobs_src, format!("victim-only-{seed}").as_bytes());
    let b_shared = stage_blob(&mut blobs_src, format!("shared-{seed}").as_bytes());
    let b_survivor_only = stage_blob(&mut blobs_src, format!("survivor-only-{seed}").as_bytes());

    let engine_cfg = EngineConfig {
        partition: PART,
        partition_rule: rule,
        idem_entries: 64,
        idem_bytes: 1 << 20,
        max_subscriptions: 64,
        max_subscriptions_per_key: 32,
        ..EngineConfig::default()
    };
    let mut engine: Engine<ScopeSealed, u64, ()> = Engine::open(
        Arc::clone(&app),
        (),
        Box::new(wal),
        None,
        engine_cfg.clone(),
    )
    .expect("open ScopeSealed engine");
    engine.set_time(Timestamp(10_000));

    let mut next_tok = 1u64;
    let mut tok = || {
        let t = next_tok;
        next_tok += 1;
        t
    };

    // 1. Grant membership on victim, survivor, and moved scopes (enables admission guards).
    for &(scope, caller) in &[
        (victim, &b"alice"[..]),
        (victim, &b"bob"[..]),
        (survivor, &b"alice"[..]),
        (survivor, &b"bob"[..]),
        (survivor, &b"clamped"[..]),
        (moved, &b"alice"[..]),
    ] {
        let t = tok();
        engine.command(
            t,
            &Caller::key(&tenant_key(scope, "acl")),
            None,
            ScopedCmd::GrantMember {
                pk: scope.to_vec(),
                caller: caller.to_vec(),
            },
        );
    }
    let _ = drive_sim_engine(&mut engine, &clock, 2_000);

    // 2. Baseline survivor write BEFORE checkpoint (< q) with surviving timer & blob.
    let t_init = tok();
    engine.command(
        t_init,
        &Caller::key(&tenant_key(survivor, "init")),
        Some(IdemKey(10)),
        ScopedCmd::Write {
            value: 100 + seed % 97,
            topics: vec![(tenant_key(survivor, "events"), b"surv-init".to_vec())],
            blobs: vec![b_survivor_only],
            timer: Some((10, Timestamp(80_000))),
        },
    );
    let init_out = drive_sim_engine(&mut engine, &clock, 2_000);
    let ckpt_lsn = match init_out.iter().find(|(t, _)| *t == t_init).map(|(_, o)| o) {
        Some(Outcome::Accepted { position, .. }) => position.lsn,
        other => panic!("expected baseline Accepted, got {other:?}"),
    };

    // Save deterministic checkpoint at ckpt_lsn (< q) for convergence replay.
    let mut ckpt_bytes = Vec::new();
    let mut core_ckpt = Core::new(Arc::clone(&app), PART, 64, 1 << 20).with_partition_rule(rule);
    let _ = wal_reader_archive
        .read(Lsn(1), ckpt_lsn.0 as usize, &mut |lsn, payload| {
            core_ckpt.apply_record(lsn, payload).expect("apply ckpt");
            Ok(())
        })
        .expect("read ckpt records");
    assert!(core_ckpt.snapshot(&mut ckpt_bytes));

    // 3. Subscribe alice (admitted), bob (admitted then revoked), mallory (refused!),
    //    and moved_sub (admitted then ended via MoveScope).
    let tok_alice_v = tok();
    let tok_alice_s = tok();
    let tok_alice_audit = tok();
    let tok_bob_s = tok();
    let tok_mallory_s = tok();
    let tok_moved = tok();

    engine.subscribe_as(tok_alice_v, b"alice", &tenant_key(victim, "events"), None);
    engine.subscribe_as(tok_alice_s, b"alice", &tenant_key(survivor, "events"), None);
    engine.subscribe_as(
        tok_alice_audit,
        b"alice",
        &tenant_key(survivor, "audit"),
        None,
    );
    engine.subscribe_as(tok_bob_s, b"bob", &tenant_key(survivor, "events"), None);
    engine.subscribe_as(
        tok_mallory_s,
        b"mallory",
        &tenant_key(survivor, "events"),
        None,
    );
    engine.subscribe_as(tok_moved, b"alice", &tenant_key(moved, "events"), None);
    let sub_outcomes = drive_sim_engine(&mut engine, &clock, 2_000);

    let mut mallory_refused = false;
    for &(t, ref out) in &sub_outcomes {
        if t == tok_mallory_s {
            assert!(
                matches!(out, Outcome::Refused(r) if r.code == RefusalCode::Forbidden),
                "unauthorized mallory must be refused with Forbidden, got {out:?}"
            );
            mallory_refused = true;
        }
    }
    assert!(mallory_refused, "mallory refusal must be observed");

    let mut sink = LiveSubSink {
        tok_alice_v,
        tok_alice_s,
        tok_alice_audit,
        tok_bob_s,
        tok_mallory_s,
        tok_moved,
        alice_victim_items: Vec::new(),
        alice_victim_ended: false,
        alice_live_s: Vec::new(),
        alice_live_audit: Vec::new(),
        bob_items: Vec::new(),
        bob_ended: false,
        moved_items: Vec::new(),
        moved_ended_refusal: None,
        mallory_pushes: 0,
        hijack_pushes: 0,
    };

    // 4. Pre-q writes:
    //    - victim writes value, off-key topic, cross-placement hijack topic,
    //      durable timer 20 (to be cancelled by erasure!), blobs [b_victim_only, b_shared],
    //      and IdemKey(20).
    let t_victim_w = tok();
    engine.command(
        t_victim_w,
        &Caller::key(&tenant_key(victim, "acct")),
        Some(IdemKey(20)),
        ScopedCmd::Write {
            value: 200 + seed % 50,
            topics: vec![
                (tenant_key(victim, "events"), b"v-pre-q".to_vec()),
                (
                    tenant_key(survivor, "events"),
                    b"cross-scope-hijack".to_vec(),
                ),
            ],
            blobs: vec![b_victim_only, b_shared],
            timer: Some((20, Timestamp(60_000))),
        },
    );
    let victim_w_out = drive_sim_engine(&mut engine, &clock, 2_000);
    let victim_write_lsn = match victim_w_out
        .iter()
        .find(|(t, _)| *t == t_victim_w)
        .map(|(_, o)| o)
    {
        Some(Outcome::Accepted { position, .. }) => position.lsn,
        other => panic!("expected victim Accepted, got {other:?}"),
    };
    sink.absorb(victim_w_out);

    //    - survivor writes value, off-key topics (:events + :audit), a deliberate
    //      cross-placement hijack topic (tested on both live AND WAL catch-up!),
    //      pins b_shared, and remembers IdemKey(30).
    let t_surv_w = tok();
    engine.command(
        t_surv_w,
        &Caller::key(&tenant_key(survivor, "acct")),
        Some(IdemKey(30)),
        ScopedCmd::Write {
            value: 300 + seed % 50,
            topics: vec![
                (tenant_key(survivor, "events"), b"s-pre-q".to_vec()),
                (tenant_key(survivor, "audit"), b"s-audit-1".to_vec()),
                (tenant_key(victim, "events"), b"cross-scope-hijack".to_vec()),
            ],
            blobs: vec![b_shared],
            timer: None,
        },
    );
    let surv_w_out = drive_sim_engine(&mut engine, &clock, 2_000);
    sink.absorb(surv_w_out);

    // 5. Revoke bob (must receive final revocation item and ZERO items afterwards)
    //    and clamp caller `clamped` to resume strictly AFTER `ckpt_lsn` (skipping `surv-init`).
    let t_revoke = tok();
    engine.command(
        t_revoke,
        &Caller::key(&tenant_key(survivor, "acl")),
        None,
        ScopedCmd::RevokeMember {
            pk: survivor.to_vec(),
            caller: b"bob".to_vec(),
            items: vec![(tenant_key(survivor, "events"), b"bob-final".to_vec())],
        },
    );
    let t_clamp = tok();
    engine.command(
        t_clamp,
        &Caller::key(&tenant_key(survivor, "acl")),
        None,
        ScopedCmd::ClampCaller {
            pk: survivor.to_vec(),
            caller: b"clamped".to_vec(),
            from: ckpt_lsn,
        },
    );
    sink.absorb(drive_sim_engine(&mut engine, &clock, 2_000));
    assert!(sink.bob_ended, "bob subscription must end on RevokeMember");
    let bob_items_before_revoke = sink.bob_items.len();
    assert_eq!(bob_items_before_revoke, 2, "bob sees s-pre-q and bob-final");

    // 6. Move `moved` scope to partition 2, test `Refusal::moved`, `route_key`,
    //    and bounded TTL exception router + failover.
    let target_partition: PartitionId = 2;
    let t_move = tok();
    engine.command(
        t_move,
        &Caller::key(&tenant_key(moved, "ctrl")),
        None,
        ScopedCmd::MoveScope {
            pk: moved.to_vec(),
            target: target_partition,
            items: vec![(tenant_key(moved, "events"), b"moved-bye".to_vec())],
        },
    );
    sink.absorb(drive_sim_engine(&mut engine, &clock, 2_000));
    let moved_refusal = sink
        .moved_ended_refusal
        .clone()
        .expect("moved scope must emit Ended(Moved)");
    assert_eq!(moved_refusal.partition, Some(target_partition));
    assert_eq!(
        sink.moved_items,
        vec![b"moved-bye".to_vec()],
        "moved subscriber must receive final moved-bye item strictly before Ended(Moved)"
    );

    // Late subscribe to moved scope is refused with Moved(Some(2)).
    let tok_moved_late = tok();
    engine.subscribe_as(tok_moved_late, b"alice", &tenant_key(moved, "events"), None);
    let moved_late_out = drive_sim_engine(&mut engine, &clock, 2_000);
    assert!(moved_late_out.iter().any(|(t, o)| {
        *t == tok_moved_late
            && matches!(o, Outcome::Refused(r) if r.code == RefusalCode::Moved && r.partition == Some(target_partition))
    }));

    // Verify SimExceptionRouter caches Moved redirect, fails over leader, honors
    // live `App::route_key`, and expires after TTL.
    let mut router = SimExceptionRouter::new(4, rule, seed, 8, 5_000 * MS);
    let moved_key = tenant_key(moved, "acct");
    assert!(router.observe_moved(&moved_key, &moved_refusal, 1_000 * MS));
    let (routed_p, initial_addr) = router.resolve(&inner, &moved_key, 2_000 * MS);
    assert_eq!(routed_p, target_partition);
    assert!(!initial_addr.is_empty());
    let failover_addr = router
        .fail_leader(target_partition)
        .expect("failover to backup member");
    assert_ne!(failover_addr, initial_addr);
    // Live App::route_key override takes effect once TTL expires.
    let override_partition = (target_partition + 1) % 4;
    inner.set_route_override(moved, override_partition);
    let (after_ttl_p, _) = router.resolve(&inner, &moved_key, 7_000 * MS);
    assert_eq!(after_ttl_p, override_partition);
    inner.clear_route_override(moved);

    // 7. Commit cryptographic erasure `q` for `victim` (sealed under DEPLOYMENT_KEY_ID!)
    //    plus post-q writes on `survivor`.
    let t_erase = tok();
    engine.command(
        t_erase,
        &Caller::key(&tenant_key(victim, "erase")),
        Some(IdemKey(40)),
        ScopedCmd::EraseScope {
            pk: victim.to_vec(),
        },
    );
    let erase_out = drive_sim_engine(&mut engine, &clock, 2_000);
    let q_lsn = match erase_out
        .iter()
        .find(|(t, _)| *t == t_erase)
        .map(|(_, o)| o)
    {
        Some(Outcome::Accepted { position, .. }) => position.lsn,
        other => panic!("expected EraseScope Accepted, got {other:?}"),
    };
    sink.absorb(erase_out);
    assert!(
        sink.alice_victim_ended,
        "victim subscriber must end when scope is erased"
    );
    assert_eq!(sink.alice_victim_items.len(), 1);
    let q_pos = Position {
        partition: PART,
        lsn: q_lsn,
    };

    // Post-q writes on survivor (ensuring several archive segments roll).
    for i in 0..8u64 {
        let t_post = tok();
        engine.command(
            t_post,
            &Caller::key(&tenant_key(survivor, &format!("post{i}"))),
            (i == 0).then_some(IdemKey(50)),
            ScopedCmd::Write {
                value: 500 + i,
                topics: vec![
                    (
                        tenant_key(survivor, "events"),
                        format!("post-{i}").into_bytes(),
                    ),
                    (
                        tenant_key(survivor, "audit"),
                        format!("audit-post-{i}").into_bytes(),
                    ),
                ],
                blobs: Vec::new(),
                timer: None,
            },
        );
        let post_out = drive_sim_engine(&mut engine, &clock, 2_000);
        sink.absorb(post_out);
    }

    // 8. Advance engine clock past BOTH T_VICTIM (60_000) and T_SURVIVOR (80_000):
    //    victim timer 20 must have been cancelled; survivor timer 10 must fire!
    engine.set_time(Timestamp(120_000));
    let timer_out = drive_sim_engine(&mut engine, &clock, 2_000);
    sink.absorb(timer_out);
    assert!(
        engine.stats().timers_fired >= 1,
        "surviving timer 10 must fire"
    );
    assert_eq!(
        engine
            .state()
            .fired_timers
            .get(&tenant_key(survivor, "init"))
            .map(Vec::as_slice),
        Some(&[10u64][..])
    );
    assert!(
        !engine
            .state()
            .fired_timers
            .contains_key(&tenant_key(victim, "acct")),
        "erased scope timer 20 must never fire"
    );
    // Advance tip_lsn to include the TimerApplied record.
    let tip_lsn = wal_reader_archive.last();
    assert!(tip_lsn > q_lsn);

    assert_eq!(
        sink.mallory_pushes, 0,
        "refused subscriber must receive 0 pushes"
    );
    assert_eq!(
        sink.hijack_pushes, 0,
        "cross-placement-key hijack must never deliver"
    );
    let live_mismatches = engine.stats().publish_topic_mismatches;
    assert!(
        live_mismatches >= 2,
        "engine must count rejected cross-placement-key publish topics"
    );
    assert_eq!(sink.alice_live_s.len(), 10);
    assert_eq!(sink.alice_live_audit.len(), 9);

    // 9. Tombstone victim's encryption key in the live KeyRing at q_pos!
    {
        let mut ring = live_ring.write().expect("key ring write lock");
        ring.tombstone(victim_key_id, q_pos)
            .expect("tombstone victim scope key");
        assert_eq!(
            ring.lookup_state(victim_key_id),
            KeyState::Erased { by: q_pos }
        );
    }
    let tombstoned_ring = live_ring.read().expect("key ring read lock").clone();

    // 10. WAL Catch-Up after key destruction:
    //     - `alice` catches up on `survivor:events` from Lsn(1) (skips erased
    //       victim record cleanly, drops surviving cross-placement hijack,
    //       delivers all 11 surviving items in exact order!).
    //     - `clamped` catches up from Lsn(1) and is clamped by `Admit::From(ckpt_lsn)`
    //       to strictly > ckpt_lsn (10 items, skipping `surv-init`!).
    let tok_alice_cu = tok();
    let tok_clamped_cu = tok();
    engine.subscribe_as(
        tok_alice_cu,
        b"alice",
        &tenant_key(survivor, "events"),
        Some(Mark::whole(Position {
            partition: PART,
            lsn: Lsn(1),
        })),
    );
    engine.subscribe_as(
        tok_clamped_cu,
        b"clamped",
        &tenant_key(survivor, "events"),
        Some(Mark::whole(Position {
            partition: PART,
            lsn: Lsn(1),
        })),
    );
    let mut follower = CatchUpFollower::new(vec![wal_reader_catchup]).with_partition_rule(rule);
    let mut alice_cu_items: Vec<(Lsn, Vec<u8>)> = Vec::new();
    let mut clamped_cu_items: Vec<(Lsn, Vec<u8>)> = Vec::new();
    let mut alice_cu_subscribed = false;
    let mut clamped_cu_subscribed = false;
    let mut catchup_done = 0usize;

    for _ in 0..2_000 {
        engine.tick();
        while let Some(job) = engine.take_catch_up() {
            follower.add(job);
        }
        follower.step(app.as_ref(), &mut |t, _key, place: Place, body| {
            assert_ne!(
                body.as_ref(),
                b"cross-scope-hijack",
                "catch-up must never deliver cross-placement-key hijack"
            );
            assert_ne!(
                body.as_ref(),
                b"v-pre-q",
                "catch-up must never deliver erased victim payload"
            );
            if *t == tok_alice_cu {
                alice_cu_items.push((place.lsn(), body.to_vec()));
            } else if *t == tok_clamped_cu {
                clamped_cu_items.push((place.lsn(), body.to_vec()));
            }
            Delivery::Taken
        });
        while let Some((id, through, how)) = follower.take_done() {
            catchup_done += 1;
            engine.caught_up(id, through, how);
        }
        while let Some((t, out)) = engine.next_outcome() {
            if matches!(out, Outcome::Subscribed { .. }) {
                if t == tok_alice_cu {
                    alice_cu_subscribed = true;
                } else if t == tok_clamped_cu {
                    clamped_cu_subscribed = true;
                }
            }
        }
        if alice_cu_subscribed && clamped_cu_subscribed && catchup_done >= 2 && engine.is_idle() {
            break;
        }
        clock.advance(250_000);
    }
    assert!(alice_cu_subscribed && clamped_cu_subscribed && catchup_done >= 2);
    assert_eq!(
        alice_cu_items.len(),
        11,
        "alice catch-up gets init + 10 items"
    );
    // Clamped caller resumed strictly after ckpt_lsn, skipping `surv-init`!
    assert!(
        clamped_cu_items.iter().all(|(lsn, _)| *lsn > ckpt_lsn),
        "Admit::From must clamp catch-up strictly after {ckpt_lsn}"
    );
    assert_eq!(clamped_cu_items.len(), 10);
    let catchup_mismatches = follower.publish_topic_mismatches();
    assert!(
        catchup_mismatches >= 1,
        "catch-up must count rejected cross-placement topics during cohort WAL scan (got {catchup_mismatches})"
    );

    // 11. Read every committed WAL record `[1..=tip_lsn]` for convergence & archive stages.
    let mut records: Vec<(Lsn, Timestamp, Vec<u8>)> = Vec::new();
    let _ = wal_reader_archive
        .read(Lsn(1), tip_lsn.0 as usize + 8, &mut |lsn, payload| {
            let view = RecordView::parse(payload).expect("parse WAL record view");
            records.push((lsn, view.at, payload.to_vec()));
            Ok(())
        })
        .expect("read full WAL");
    assert_eq!(records.len(), tip_lsn.0 as usize);

    // 12. Byte-for-byte convergence WITH key vs WITHOUT key vs Replica + pending_erasures.bin.
    let app_with = Arc::new(ScopeSealed::new(
        ScopedProofApp::new(rule),
        Arc::new(RwLock::new(ring_with_key)),
        scope_keys.clone(),
        seed,
    ));
    let app_without = Arc::new(ScopeSealed::new(
        ScopedProofApp::new(rule),
        Arc::new(RwLock::new(tombstoned_ring.clone())),
        scope_keys.clone(),
        seed,
    ));

    let mut core_with = Core::restore(
        Arc::clone(&app_with),
        PART,
        64,
        1 << 20,
        ckpt_lsn,
        &ckpt_bytes,
    )
    .expect("restore core_with")
    .with_partition_rule(rule);
    let mut core_without = Core::restore(
        Arc::clone(&app_without),
        PART,
        64,
        1 << 20,
        ckpt_lsn,
        &ckpt_bytes,
    )
    .expect("restore core_without")
    .with_partition_rule(rule);

    let mut snap_with_q = Vec::new();
    let mut snap_without_q = Vec::new();
    let mut snap_with_tip = Vec::new();
    let mut snap_without_tip = Vec::new();

    for (lsn, _ts, payload) in &records {
        if *lsn <= ckpt_lsn {
            continue;
        }
        core_with
            .apply_record(*lsn, payload)
            .expect("apply with key");
        core_without
            .apply_record(*lsn, payload)
            .expect("apply without key");
        if *lsn == q_lsn {
            assert!(core_with.snapshot(&mut snap_with_q));
            assert!(core_without.snapshot(&mut snap_without_q));
        }
        if *lsn == tip_lsn {
            assert!(core_with.snapshot(&mut snap_with_tip));
            assert!(core_without.snapshot(&mut snap_without_tip));
        }
    }
    assert_eq!(
        snap_with_q, snap_without_q,
        "sealed snapshots WITH vs WITHOUT victim key must match byte-for-byte at q"
    );
    assert_eq!(
        snap_with_tip, snap_without_tip,
        "sealed snapshots WITH vs WITHOUT victim key must match byte-for-byte at tip"
    );
    assert!(core_with.timer(20).is_none());

    // Build an in-memory log holding the exact WAL records to drive Replica + BlobPinFollower.
    let mut replay_log = MemLog::new();
    append_memlog_records(&mut replay_log, &records);

    let pending_dir = TempDir::new(&format!("pending-{seed}"));
    let pending_zr: Arc<dyn Dir> =
        StdDir::open(pending_dir.path(), StdOptions::default()).expect("open pending dir");
    let snaps = MemSnapshotStore::new();
    snaps
        .clone()
        .save(ckpt_lsn, &ckpt_bytes)
        .expect("save ckpt");
    let core_rep = Core::restore(
        Arc::clone(&app_without),
        PART,
        64,
        1 << 20,
        ckpt_lsn,
        &ckpt_bytes,
    )
    .expect("restore replica core")
    .with_partition_rule(rule);
    let mut rep = Replica::new(
        core_rep,
        replay_log.reopen().reader().expect("replay reader"),
        Box::new(snaps),
        1, // checkpoint every single record (including between victim_write_lsn and q_lsn!)
    )
    .with_pending_dir(Arc::clone(&pending_zr), 1 << 20);
    while rep.step().expect("replica step") {}
    assert_eq!(rep.newest(), tip_lsn);
    assert_eq!(
        validate_pending_erasures_file(&*pending_zr, PENDING_ERASURES_FILE, tip_lsn)
            .expect("validate pending erasures"),
        0
    );
    let mut snap_rep_tip = Vec::new();
    assert!(rep.core().snapshot(&mut snap_rep_tip));
    assert_eq!(
        snap_with_tip, snap_rep_tip,
        "Replica restore with mid-erasure checkpoints must match live snapshot byte-for-byte"
    );

    // 13. BlobPinFollower convergence WITH key vs WITHOUT key!
    let mut blobs_with = MemBlobStore::new();
    let mut blobs_without = MemBlobStore::new();
    for payload in [
        format!("victim-only-{seed}"),
        format!("shared-{seed}"),
        format!("survivor-only-{seed}"),
    ] {
        let _ = stage_blob(&mut blobs_with, payload.as_bytes());
        let _ = stage_blob(&mut blobs_without, payload.as_bytes());
    }
    let mut pf_with = BlobPinFollower::new(
        Arc::clone(&app_with),
        PART,
        shared_blob_store(&blobs_with),
        replay_log.reopen().reader().expect("pf_with reader"),
        Arc::new(BlobPins::new(1)),
        replay_log.reopen().first(),
    )
    .expect("open pf_with")
    .with_partition_rule(rule);
    let mut pf_without = BlobPinFollower::new(
        Arc::clone(&app_without),
        PART,
        shared_blob_store(&blobs_without),
        replay_log.reopen().reader().expect("pf_without reader"),
        Arc::new(BlobPins::new(1)),
        replay_log.reopen().first(),
    )
    .expect("open pf_without")
    .with_partition_rule(rule);
    while pf_with.step().expect("pf_with step") {}
    while pf_without.step().expect("pf_without step") {}
    assert_eq!(
        blobs_with.pin_entries_snapshot(PART).expect("pins with"),
        blobs_without
            .pin_entries_snapshot(PART)
            .expect("pins without"),
        "BlobPinFollower stores WITH vs WITHOUT key must converge byte-for-byte"
    );
    // The released blob goes at the next sweep past the time it is held until.
    blobs_with
        .sweep(Timestamp(u64::MAX), 16)
        .expect("sweep the released blob");
    assert!(!blobs_with.contains(&b_victim_only).expect("contains"));
    assert!(blobs_with.contains(&b_shared).expect("contains"));
    assert!(blobs_with.contains(&b_survivor_only).expect("contains"));

    // 14. Post-erasure idempotent repeats:
    //     - victim IdemKey(20) -> Outcome::ReplyErased { position: (0, victim_write_lsn) }
    //     - survivor IdemKey(30) -> Outcome::Accepted { duplicate: true, reply: ScopeLocal(..) }
    //     - erasure IdemKey(40) -> Outcome::Accepted { duplicate: true, reply: Control(0) }
    let mut eng_after: Engine<ScopeSealed, u64, ()> = Engine::open(
        Arc::clone(&app_without),
        (),
        Box::new(replay_log.reopen()),
        Some((tip_lsn, &snap_rep_tip)),
        engine_cfg,
    )
    .expect("open post-erasure engine");
    eng_after.set_time(Timestamp(130_000));
    eng_after.command(
        1,
        &Caller::key(&tenant_key(victim, "acct")),
        Some(IdemKey(20)),
        ScopedCmd::Write {
            value: 999,
            topics: Vec::new(),
            blobs: Vec::new(),
            timer: None,
        },
    );
    eng_after.command(
        2,
        &Caller::key(&tenant_key(survivor, "acct")),
        Some(IdemKey(30)),
        ScopedCmd::Write {
            value: 999,
            topics: Vec::new(),
            blobs: Vec::new(),
            timer: None,
        },
    );
    eng_after.command(
        3,
        &Caller::key(&tenant_key(victim, "erase")),
        Some(IdemKey(40)),
        ScopedCmd::EraseScope {
            pk: victim.to_vec(),
        },
    );
    let mut repeat_out = Vec::new();
    for _ in 0..1_000 {
        eng_after.tick();
        while let Some(item) = eng_after.next_outcome() {
            repeat_out.push(item);
        }
        if eng_after.is_idle() {
            break;
        }
    }
    assert_eq!(repeat_out.len(), 3);
    assert_eq!(
        repeat_out[0],
        (
            1,
            Outcome::ReplyErased {
                position: Position {
                    partition: PART,
                    lsn: victim_write_lsn,
                }
            }
        )
    );
    assert!(matches!(
        repeat_out[1],
        (
            2,
            Outcome::Accepted {
                reply: ScopedReply::ScopeLocal(v),
                duplicate: true,
                ..
            }
        ) if v == 300 + seed % 50
    ));
    assert!(matches!(
        repeat_out[2],
        (
            3,
            Outcome::Accepted {
                reply: ScopedReply::Control(0),
                duplicate: true,
                ..
            }
        )
    ));

    StageBResult {
        q_lsn,
        tip_lsn,
        live_mismatches,
        catchup_mismatches,
        alice_live_items: sink.alice_live_s.len(),
        alice_catchup_items: alice_cu_items.len(),
        bob_items_before_revoke,
        records,
        snap_at_tip: snap_with_tip,
        tombstoned_ring,
        scope_keys,
    }
}

fn run_stage_c_cluster_and_archive(
    seed: u64,
    rule: PartitionRule,
    victim_idx: usize,
    stage_b: &StageBResult,
) -> (usize, usize, u64, Digest) {
    let victim_key_id = TENANT_KEY_IDS[victim_idx];

    // 1. 3-node ClusterWorld: down member past erase_deadline -> ErasureGate destroys
    //    key -> returning member installs peer snapshot >= q -> ClusterWorld::check().
    let mut world = ClusterWorld::new(cluster_cfg(seed ^ 0xC000));
    let primary = wait_primary(&mut world, 5_000 * MS);
    let down_node = (primary + 2) % 3;
    let peer_node = (primary + 1) % 3;

    let before_q = commit_until_lsn(&mut world, Lsn(3));
    world.advance(50 * MS);
    let down_before = world.keeper_lsn(down_node).expect("down_node keeper");
    world.crash(down_node);

    let cluster_q = commit_until_lsn(&mut world, Lsn(before_q.0 + 3));
    let cluster_q_pos = Position {
        partition: PART,
        lsn: cluster_q,
    };
    let _ = commit_until_lsn(&mut world, Lsn(cluster_q.0 + 12));
    let snap_until = world.now() + 2_000 * MS;
    let active_primary = loop {
        let p = wait_primary(&mut world, 5_000 * MS);
        if world.replica(p).is_some_and(|r| r.snapshot() >= cluster_q) {
            break p;
        }
        assert!(
            world.now() < snap_until,
            "live primary must hold snapshot >= q ({cluster_q})"
        );
        world.advance(10 * MS);
    };

    let deadline = world
        .replica(active_primary)
        .expect("active primary")
        .erase_deadline();
    let mut gate = ErasureGate::new(deadline).expect("create ErasureGate");
    let gate_key = format!("scope-key-{victim_key_id}").into_bytes();
    gate.schedule(gate_key.clone(), cluster_q_pos)
        .expect("schedule erasure");

    let mut actions = Vec::new();
    let t_durable = world.now();
    gate.step_replica(
        world.replica(active_primary).expect("active primary"),
        t_durable,
        &mut actions,
    );
    assert_eq!(
        actions,
        vec![ErasureAction::Tombstone {
            key_id: gate_key.clone(),
            at: cluster_q_pos,
        }]
    );

    actions.clear();
    world.advance(deadline / 2);
    let mid_primary = wait_primary(&mut world, 5_000 * MS);
    gate.step_replica(
        world.replica(mid_primary).expect("mid primary"),
        world.now(),
        &mut actions,
    );
    assert!(actions.is_empty());
    assert_eq!(
        gate.phase(&gate_key),
        Some(ErasurePhase::Tombstoned {
            durable_at: t_durable
        })
    );

    world.advance(deadline);
    let end_primary = wait_primary(&mut world, 5_000 * MS);
    gate.step_replica(
        world.replica(end_primary).expect("end primary"),
        world.now(),
        &mut actions,
    );
    assert_eq!(
        actions,
        vec![ErasureAction::Destroy {
            key_id: gate_key.clone(),
            at: cluster_q_pos,
            reason: DestroyReason::DeadlineElapsed,
        }]
    );

    // Apply the real key destruction to the cluster's KeyRing and confirm it
    // matches Stage B's tombstoned state.
    let (mut cluster_ring, _) = build_key_ring(seed);
    let victim_q_pos = Position {
        partition: PART,
        lsn: stage_b.q_lsn,
    };
    cluster_ring
        .tombstone(victim_key_id, victim_q_pos)
        .expect("tombstone cluster ring on DeadlineElapsed");
    assert_eq!(
        cluster_ring.lookup_state(victim_key_id),
        stage_b.tombstoned_ring.lookup_state(victim_key_id)
    );

    // Down member returns behind q -> installs peer snapshot at or past q.
    world.restart(down_node);
    let local_at = world.keeper_lsn(down_node).expect("restarted keeper");
    assert!(local_at <= down_before && local_at < cluster_q);
    assert_eq!(gate.required_snapshot_lsn(PART, local_at), Some(cluster_q));

    let installed_before = world
        .replica(down_node)
        .expect("restarted replica")
        .counters()
        .installed;
    assert!(world.request_snapshot_at(down_node, cluster_q));
    let until = world.now() + 10_000 * MS;
    while world.now() < until {
        if let Some(r) = world.replica(down_node)
            && !r.needs_snapshot()
            && world.keeper_lsn(down_node).is_some_and(|l| l >= cluster_q)
        {
            break;
        }
        world.advance(10 * MS);
    }
    let down_rep = world.replica(down_node).expect("down_rep");
    assert!(!down_rep.needs_snapshot());
    assert!(down_rep.counters().installed > installed_before);
    assert!(world.keeper_lsn(down_node).expect("keeper") >= cluster_q);
    world.settle(SETTLE).expect("cluster settle");
    world.check().expect("cluster world check");

    // 2. Per-member `zr_archive::Archive` on all 3 members' `SimDisk`s with
    //    deterministic cut policy, local retention cap, `MemSecondCopy` upload
    //    + eviction, peer/remote gap backfill on `down_node`, head equality,
    //    `verify_archive`, and offline archive restore!
    let cut = CutPolicy {
        max_segment_bytes: 512,
        max_segment_age_ns: 0,
    };
    let local_max_bytes = 2_048u64;
    let arch_cfg = ArchiveConfig::new(PART, 1, cut, local_max_bytes);
    let remote = MemSecondCopy::new();

    let mut arch_primary =
        Archive::open(world.disk(primary).dir("archive"), arch_cfg).expect("open primary archive");
    let mut arch_peer =
        Archive::open(world.disk(peer_node).dir("archive"), arch_cfg).expect("open peer archive");
    let mut arch_down =
        Archive::open(world.disk(down_node).dir("archive"), arch_cfg).expect("open down archive");

    // Live members (primary + peer) archive every committed record [1..=tip].
    for (lsn, ts, payload) in &stage_b.records {
        arch_primary
            .append(*lsn, *ts, payload)
            .expect("primary archive append");
        arch_peer
            .append(*lsn, *ts, payload)
            .expect("peer archive append");
    }
    let _ = arch_primary.flush_segment().expect("primary flush");
    let _ = arch_peer.flush_segment().expect("peer flush");

    assert_eq!(
        compare_heads(&arch_primary.head(), &arch_peer.head()),
        HeadComparison::Equal,
        "live replicas must produce identical archive chain heads"
    );
    let peer_segments: Vec<_> = arch_primary.manifest().segments.clone();
    assert!(
        peer_segments.len() >= 3,
        "expected >= 3 rolled segments, got {}",
        peer_segments.len()
    );

    // Verify segment files are byte-for-byte identical across live replicas.
    for seg in &peer_segments {
        let a = arch_primary
            .read_segment_bytes(seg.first_lsn)
            .expect("primary seg bytes");
        let b = arch_peer
            .read_segment_bytes(seg.first_lsn)
            .expect("peer seg bytes");
        assert_eq!(a, b, "live replicas must produce byte-identical .zra files");
    }

    // Enforce local retention bound on primary & peer via MemSecondCopy upload + evict.
    let mut evicted = 0usize;
    for seg in peer_segments.iter().take(peer_segments.len() - 1) {
        arch_primary
            .copy_and_verify(seg.first_lsn, &remote)
            .expect("primary upload to second copy");
        arch_peer
            .copy_and_verify(seg.first_lsn, &remote)
            .expect("peer upload to second copy");
        if arch_primary.local_bytes() > local_max_bytes / 2 {
            arch_primary
                .evict_local(seg.first_lsn)
                .expect("primary evict local");
            evicted += 1;
        }
        if arch_peer.local_bytes() > local_max_bytes / 2 {
            arch_peer
                .evict_local(seg.first_lsn)
                .expect("peer evict local");
        }
    }
    assert!(
        evicted >= 1,
        "at least one closed segment must be evicted locally"
    );
    assert!(arch_primary.local_bytes() <= local_max_bytes);
    assert!(arch_peer.local_bytes() <= local_max_bytes);

    // Down member archived only segment 0 before crashing, missed segments
    // 1..=gap_seg_idx (covering q_lsn!) while down, then resumed archiving
    // segments after gap_seg_idx once it installed a peer snapshot!
    let pre_crash_last = peer_segments[0].last_lsn;
    let gap_seg_idx = peer_segments
        .iter()
        .position(|s| s.last_lsn >= stage_b.q_lsn)
        .unwrap_or(peer_segments.len() - 2)
        .clamp(1, peer_segments.len() - 2);
    let gap_first = Lsn(pre_crash_last.0 + 1);
    let gap_last = peer_segments[gap_seg_idx].last_lsn;
    let gap_end_digest = peer_segments[gap_seg_idx].digest;

    for (lsn, ts, payload) in &stage_b.records {
        if *lsn <= pre_crash_last {
            arch_down
                .append(*lsn, *ts, payload)
                .expect("down pre-crash append");
        }
    }
    let _ = arch_down.flush_segment().expect("down pre-crash flush");
    arch_down
        .record_gap_with_head(gap_first, gap_last, Some(gap_end_digest))
        .expect("record down member archive gap");
    assert!(!arch_down.is_whole());

    for (lsn, ts, payload) in &stage_b.records {
        if *lsn > gap_last {
            arch_down
                .append(*lsn, *ts, payload)
                .expect("down post-snapshot append");
        }
    }
    let _ = arch_down.flush_segment().expect("down post-snapshot flush");

    // Backfill down_node's missed segments in reverse order (proving reverse
    // cryptographic hash-chain authentication from gap_end_digest back to seg 0),
    // copying from peer when local or falling back to MemSecondCopy when evicted!
    for seg in peer_segments[1..=gap_seg_idx].iter().rev() {
        let bytes = match arch_peer.read_segment_bytes(seg.first_lsn) {
            Ok(local_bytes) => local_bytes,
            Err(_) => {
                let key = SecondCopyKey {
                    partition: PART,
                    first_lsn: seg.first_lsn,
                    digest: seg.digest,
                };
                remote.get(&key).expect("fetch evicted segment from remote")
            }
        };
        arch_down
            .install_repaired_segment(&bytes, None)
            .expect("install repaired segment on down_node");
    }

    // Bring down_node within local_max_bytes as well.
    for seg in peer_segments.iter().take(peer_segments.len() - 1) {
        if arch_down.local_bytes() <= local_max_bytes {
            break;
        }
        arch_down
            .copy_and_verify(seg.first_lsn, &remote)
            .expect("down upload to second copy");
        arch_down
            .evict_local(seg.first_lsn)
            .expect("down evict local");
    }

    // All three members must be whole, head-equal, within local quota, and verify clean!
    for (label, arch) in [
        ("primary", &arch_primary),
        ("peer", &arch_peer),
        ("down", &arch_down),
    ] {
        assert!(arch.is_whole(), "{label} archive must be whole");
        assert!(
            arch.local_bytes() <= local_max_bytes,
            "{label} archive exceeded local_max_bytes"
        );
        let report = arch.verify_archive(Some(&remote));
        assert!(
            report.is_ok(),
            "{label} archive verify failed: {:?}",
            report.damage
        );
    }
    assert_eq!(
        compare_heads(&arch_primary.head(), &arch_down.head()),
        HeadComparison::Equal,
        "repaired down_node archive head must equal primary archive head"
    );

    // 3. Offline archive restore from down_node's repaired archive using the
    //    tombstoned cluster KeyRing + Replica::with_pending_dir -> byte-for-byte
    //    convergence with Stage B's live sealed snapshot!
    let mut restored_records_vec: Vec<(Lsn, Timestamp, Vec<u8>)> = Vec::new();
    let restored_records = arch_down
        .restore_each(Lsn(1), Some(&remote), |rec| {
            restored_records_vec.push((rec.position.lsn, rec.timestamp, rec.payload));
            Ok(())
        })
        .expect("offline Archive::restore_each");
    assert_eq!(restored_records, stage_b.tip_lsn.0);
    let mut restored_log = MemLog::new();
    append_memlog_records(&mut restored_log, &restored_records_vec);

    let app_restore = Arc::new(ScopeSealed::new(
        ScopedProofApp::new(rule),
        Arc::new(RwLock::new(cluster_ring)),
        stage_b.scope_keys.clone(),
        seed,
    ));
    let offline_dir = TempDir::new(&format!("offline-{seed}"));
    let offline_zr: Arc<dyn Dir> =
        StdDir::open(offline_dir.path(), StdOptions::default()).expect("open offline dir");
    let offline_snaps = MemSnapshotStore::new();
    let core_offline =
        Core::new(Arc::clone(&app_restore), PART, 64, 1 << 20).with_partition_rule(rule);
    let mut offline_rep = Replica::new(
        core_offline,
        restored_log.reopen().reader().expect("offline reader"),
        Box::new(offline_snaps),
        1,
    )
    .with_pending_dir(Arc::clone(&offline_zr), 1 << 20);
    while offline_rep.step().expect("offline replica step") {}
    assert_eq!(offline_rep.newest(), stage_b.tip_lsn);
    assert_eq!(
        validate_pending_erasures_file(&*offline_zr, PENDING_ERASURES_FILE, stage_b.tip_lsn)
            .expect("validate offline pending_erasures.bin"),
        0
    );
    let mut snap_offline = Vec::new();
    assert!(offline_rep.core().snapshot(&mut snap_offline));
    assert_eq!(
        snap_offline, stage_b.snap_at_tip,
        "offline archive restore without destroyed key must match live sealed snapshot byte-for-byte"
    );

    (
        peer_segments.len(),
        evicted,
        restored_records,
        arch_down.head().digest,
    )
}

fn run_combined_seed(seed: u64) -> CombinedReport {
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let mut rng = Rng::new(seed ^ 0x29_0001);
    let victim_idx = (rng.next_u64() as usize) % TENANTS.len();

    let (world_recoveries, world_topic_mismatches) = run_single_node_world(seed, rule, victim_idx);
    let stage_b = run_stage_b(seed, rule, victim_idx);
    let (archive_segments, archive_evicted, archive_restored_records, archive_head_digest) =
        run_stage_c_cluster_and_archive(seed, rule, victim_idx, &stage_b);

    CombinedReport {
        seed,
        victim_tenant: victim_idx,
        world_recoveries,
        world_topic_mismatches,
        live_topic_mismatches: stage_b.live_mismatches,
        catchup_topic_mismatches: stage_b.catchup_mismatches,
        alice_live_items: stage_b.alice_live_items,
        alice_catchup_items: stage_b.alice_catchup_items,
        bob_items_before_revoke: stage_b.bob_items_before_revoke,
        q_lsn: stage_b.q_lsn.0,
        tip_lsn: stage_b.tip_lsn.0,
        archive_segments,
        archive_evicted,
        archive_restored_records,
        archive_head_digest,
        snapshot_len: stage_b.snap_at_tip.len(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn combined_scoped_erasure_archive_single_node_and_cluster_matrix() {
    let seeds = common::soak_seeds(29_900, DEFAULT_SEEDS);
    let reports = common::each(seeds, run_combined_seed);
    assert!(!reports.is_empty());
    for report in &reports {
        assert!(report.world_recoveries >= 3);
        assert!(report.world_topic_mismatches >= 6);
        assert!(report.live_topic_mismatches >= 2);
        assert!(report.catchup_topic_mismatches >= 1);
        assert_eq!(report.alice_live_items, 10);
        assert_eq!(report.alice_catchup_items, 11);
        assert_eq!(report.bob_items_before_revoke, 2);
        assert!(report.tip_lsn > report.q_lsn);
        assert!(report.archive_segments >= 3);
        assert!(report.archive_evicted >= 1);
        assert_eq!(report.archive_restored_records, report.tip_lsn);
        assert!(report.snapshot_len > 0);
    }
}

#[test]
fn identical_seed_produces_identical_combined_report() {
    let first = run_combined_seed(29_942);
    let second = run_combined_seed(29_942);
    assert_eq!(
        first, second,
        "identical seed must produce byte-identical archive head and combined report"
    );
}

#[test]
fn self_destroying_erasure_key_and_routing_exception_guards_hold() {
    // Non-self-destroying key and placement guards refuse self-destruction.
    assert_eq!(
        reject_self_destroying_key(KeyChoice::Key(101), Some(101)),
        Err(GuardError::SelfDestroyingKey { key_id: 101 })
    );
    assert_eq!(
        reject_self_destroying_placement(b"t1", b"t1"),
        Err(GuardError::SelfDestroyingScope)
    );
    assert_eq!(
        choose_fact_key(
            SealMode::AllScope {
                deployment_key: 101
            },
            Some(101),
            FactRole::Erasure {
                erased_scope_key: Some(101)
            }
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 101 })
    );
    assert_eq!(
        choose_fact_key(
            SealMode::AllScope {
                deployment_key: DEPLOYMENT_KEY_ID
            },
            Some(101),
            FactRole::Erasure {
                erased_scope_key: Some(101)
            }
        ),
        Ok(KeyChoice::Key(DEPLOYMENT_KEY_ID))
    );

    // Exception cache enforces capacity bound and TTL expiry deterministically.
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let app = ScopedProofApp::new(rule);
    let mut router = SimExceptionRouter::new(4, rule, 77, 2, 1_000 * MS);
    assert!(router.observe_moved(b"t0:k", &Refusal::moved(Some(1), "m"), 100 * MS));
    assert!(router.observe_moved(b"t1:k", &Refusal::moved(Some(2), "m"), 200 * MS));
    assert!(router.observe_moved(b"t2:k", &Refusal::moved(Some(3), "m"), 300 * MS));
    assert_eq!(
        router.exceptions.len(),
        2,
        "bounded exception cache must evict oldest entry past capacity"
    );
    assert!(!router.exceptions.contains_key(&b"t0"[..]));
    assert_eq!(router.resolve(&app, b"t1:other", 500 * MS).0, 2);
    assert_eq!(router.resolve(&app, b"t2:other", 500 * MS).0, 3);
    // Past TTL for t1 (200ms + 1000ms = 1200ms), t1 falls back to default hash.
    let expected_default = router.partitioner.route_for(&app, b"t1:other").unwrap();
    assert_eq!(
        router.resolve(&app, b"t1:other", 1_500 * MS).0,
        expected_default
    );
}
