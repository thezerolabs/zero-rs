//! End-to-end `Runtime` cryptographic erasure integration tests (group and
//! single-node) with real `zr_seal::KeyRing` + `KeyRingEraseStore` and v2
//! context-bound per-scope AEAD sealing.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    EraseKeyStore, GroupConfig, Inbound, KeyDestroyReason, Outcome, PeerLinks, ReplicaConfig,
    Runtime,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, Nanos,
    PartitionId, PartitionRule, Position, QueryCtx, RefusalCode, RoutingSeed, SnapshotCtx,
    Timestamp,
};
use zr_io::Clock;
use zr_seal::envelope::{
    AadContext, SealV2Error, open_snapshot_with_context, open_with_context, seal_snapshot_v2,
    seal_v2_with_key,
};
use zr_seal::scope::{
    FactRole, KeyChoice, SealMode, choose_fact_key, reject_self_destroying_key,
    reject_self_destroying_placement,
};
use zr_seal::{Algorithm, KeyRing, KeyRingEraseStore, KeyState, NONCE_LEN, NonceSource};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([0xE5; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

const DEPLOYMENT_KEY_ID: u32 = 1;
const TENANT_A: &[u8] = b"tenant-a";
const TENANT_B: &[u8] = b"tenant-b";
const TENANT_A_KEY_ID: u32 = 10;
const TENANT_B_KEY_ID: u32 = 20;

const DEPLOYMENT_KEY_BYTES: [u8; 32] = [0x11; 32];
const TENANT_A_KEY_BYTES: [u8; 32] = [0xAA; 32];
const TENANT_B_KEY_BYTES: [u8; 32] = [0xBB; 32];

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-runtime-erasure-{label}-{}-{id}",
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

/// Shared controllable wall/monotonic offset paired with per-boot clocks whose
/// `now()` starts near zero on every reboot (matching `SystemClock::new()`),
/// exercising durable `erasure_gate.bin` deadline tracking across restarts.
struct SharedClockBase {
    started: Instant,
    base_wall_ns: u64,
    extra_ns: AtomicU64,
}

impl SharedClockBase {
    fn new(base_wall_ns: u64) -> Arc<SharedClockBase> {
        Arc::new(SharedClockBase {
            started: Instant::now(),
            base_wall_ns,
            extra_ns: AtomicU64::new(0),
        })
    }

    fn total_elapsed_ns(&self) -> u64 {
        let real = self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        real.saturating_add(self.extra_ns.load(Ordering::Acquire))
    }

    fn advance(&self, delta_ns: u64) {
        self.extra_ns.fetch_add(delta_ns, Ordering::AcqRel);
    }

    fn boot_clock(self: &Arc<SharedClockBase>) -> Arc<BootClock> {
        Arc::new(BootClock {
            base: self.clone(),
            boot_at_ns: self.total_elapsed_ns(),
        })
    }
}

struct BootClock {
    base: Arc<SharedClockBase>,
    boot_at_ns: u64,
}

impl Clock for BootClock {
    fn now(&self) -> Nanos {
        self.base.total_elapsed_ns().saturating_sub(self.boot_at_ns)
    }

    fn wall(&self) -> Timestamp {
        Timestamp(
            self.base
                .base_wall_ns
                .saturating_add(self.base.total_elapsed_ns()),
        )
    }
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Node>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = Node::Waiting(VecDeque::new());
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(slot, Node::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, message) in waiting {
            inbound.deliver(version, message);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(Node::Running(inbound)) => inbound.clone(),
                Some(Node::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = Node::Stopped;
    }
}

// ---------------------------------------------------------------------------
// Per-scope sealed multi-tenant application
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cmd {
    Put { value: u64 },
    EraseScope { pk: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Fact {
    Put { value: u64 },
    ScopeErased { pk: Vec<u8> },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    values: BTreeMap<Vec<u8>, u64>,
    erased: BTreeSet<Vec<u8>>,
}

struct CounterNonces {
    prefix: [u8; 4],
    issued: AtomicU64,
}

impl CounterNonces {
    fn new(node_tag: u16) -> CounterNonces {
        let b = node_tag.to_le_bytes();
        CounterNonces {
            prefix: [0x01, b[0], b[1], 0x5A],
            issued: AtomicU64::new(0),
        }
    }
}

impl NonceSource for CounterNonces {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let n = self.issued.fetch_add(1, Ordering::Relaxed);
        let mut out = [0u8; NONCE_LEN];
        out[0..4].copy_from_slice(&self.prefix);
        out[4..12].copy_from_slice(&n.to_be_bytes());
        Some(out)
    }
}

struct FixedNonce([u8; NONCE_LEN]);

impl NonceSource for FixedNonce {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        Some(self.0)
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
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

struct SealedTenantApp {
    rule: PartitionRule,
    mode: SealMode,
    keys: Arc<RwLock<KeyRing>>,
    scope_keys: BTreeMap<Vec<u8>, u32>,
    nonces: CounterNonces,
    decoded_tenant_a_puts: Arc<AtomicU64>,
}

impl SealedTenantApp {
    fn new(
        keys: Arc<RwLock<KeyRing>>,
        node_tag: u16,
        decoded_tenant_a_puts: Arc<AtomicU64>,
    ) -> SealedTenantApp {
        let mut scope_keys = BTreeMap::new();
        scope_keys.insert(TENANT_A.to_vec(), TENANT_A_KEY_ID);
        scope_keys.insert(TENANT_B.to_vec(), TENANT_B_KEY_ID);
        SealedTenantApp {
            rule: PartitionRule::prefix(b':', 1).unwrap(),
            mode: SealMode::AllScope {
                deployment_key: DEPLOYMENT_KEY_ID,
            },
            keys,
            scope_keys,
            nonces: CounterNonces::new(node_tag),
            decoded_tenant_a_puts,
        }
    }

    fn pk<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        self.rule.placement_key(key).unwrap_or(key)
    }

    fn key_for_scope(&self, pk: &[u8]) -> Option<u32> {
        self.scope_keys.get(pk).copied()
    }

    fn encode_plain_fact(fact: &Fact, out: &mut Vec<u8>) {
        match fact {
            Fact::Put { value } => {
                out.push(1);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Fact::ScopeErased { pk } => {
                out.push(2);
                put_bytes(out, pk);
            }
        }
    }

    fn decode_plain_fact(mut rest: &[u8]) -> Result<Fact, CodecError> {
        let (&tag, tail) = rest
            .split_first()
            .ok_or_else(|| CodecError::new("empty fact"))?;
        rest = tail;
        let fact = match tag {
            1 => Fact::Put {
                value: take_u64(&mut rest)?,
            },
            2 => Fact::ScopeErased {
                pk: take_bytes(&mut rest)?,
            },
            other => return Err(CodecError::new(format!("unknown fact tag {other}"))),
        };
        if !rest.is_empty() {
            return Err(CodecError::new("trailing fact bytes"));
        }
        Ok(fact)
    }
}

impl App for SealedTenantApp {
    type Command = Cmd;
    type Query = ();
    type Fact = Fact;
    type Reply = u64;
    type Answer = Option<u64>;
    type Rejection = &'static str;
    type State = State;

    fn init(&self, _partition: PartitionId) -> State {
        State::default()
    }

    fn decide(
        &self,
        state: &State,
        command: &Cmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, &'static str> {
        match command {
            Cmd::Put { value } => {
                let pk = self.pk(ctx.key);
                if state.erased.contains(pk) {
                    return Err("scope erased");
                }
                facts.push(Fact::Put { value: *value });
                Ok(*value)
            }
            Cmd::EraseScope { pk } => {
                if !state.erased.contains(pk) {
                    facts.push(Fact::ScopeErased { pk: pk.clone() });
                }
                Ok(0)
            }
        }
    }

    fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            Fact::Put { value } => {
                state.values.insert(ctx.key.to_vec(), *value);
            }
            Fact::ScopeErased { pk } => {
                state.values.retain(|k, _| self.pk(k) != pk.as_slice());
                state.erased.insert(pk.clone());
            }
        }
    }

    fn query(&self, state: &State, _query: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
        state.values.get(ctx.key).copied()
    }

    fn erases<'a>(&self, fact: &'a Fact) -> Option<&'a [u8]> {
        match fact {
            Fact::ScopeErased { pk } => Some(pk.as_slice()),
            Fact::Put { .. } => None,
        }
    }

    fn encode_fact(&self, fact: &Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let cmd_pk = self.pk(ctx.key);
        let scope_key = self.key_for_scope(cmd_pk);
        let role = match fact {
            Fact::Put { .. } => FactRole::ScopeLocal,
            Fact::ScopeErased { pk } => FactRole::Erasure {
                erased_scope_key: self.key_for_scope(pk),
            },
        };
        let choice = choose_fact_key(self.mode, scope_key, role).expect("choose_fact_key");
        if let Fact::ScopeErased { pk } = fact {
            reject_self_destroying_key(choice, self.key_for_scope(pk))
                .expect("non-self-destroying key");
            reject_self_destroying_placement(pk, self.pk(ctx.key))
                .expect("non-self-destroying placement key");
        }
        let KeyChoice::Key(key_id) = choice else {
            panic!("AllScope always selects a key");
        };
        let mut plain = Vec::new();
        Self::encode_plain_fact(fact, &mut plain);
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
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        match open_with_context(&*ring, AadContext::Fact(*ctx), bytes)
            .map_err(|e| CodecError::new(e.to_string()))?
        {
            DecodeOutcome::Value(plain) => {
                let fact = Self::decode_plain_fact(&plain)?;
                if matches!(fact, Fact::Put { .. }) && self.pk(ctx.key) == TENANT_A {
                    self.decoded_tenant_a_puts.fetch_add(1, Ordering::AcqRel);
                }
                Ok(DecodeOutcome::Value(fact))
            }
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unexpected fact decode outcome")),
        }
    }

    fn encode_reply(&self, reply: &u64, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let cmd_pk = self.pk(ctx.key);
        let key_id = self.key_for_scope(cmd_pk).unwrap_or(DEPLOYMENT_KEY_ID);
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = 0x40 | ((ctx.partition as u8) & 0x3F);
        nonce[4..12].copy_from_slice(&ctx.position.lsn.0.to_be_bytes());
        let plain = reply.to_le_bytes();
        let ring = self.keys.read().expect("key ring read lock");
        seal_v2_with_key(
            &*ring,
            key_id,
            &FixedNonce(nonce),
            AadContext::Reply(*ctx),
            &plain,
            out,
        )
        .expect("seal v2 reply");
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        match open_with_context(&*ring, AadContext::Reply(*ctx), bytes)
            .map_err(|e| CodecError::new(e.to_string()))?
        {
            DecodeOutcome::Value(mut plain) => {
                let mut rest = plain.as_slice();
                let v = take_u64(&mut rest)?;
                plain.fill(0);
                Ok(DecodeOutcome::Value(v))
            }
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unexpected reply decode outcome")),
        }
    }

    fn snapshot(&self, state: &State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        let mut plain = Vec::new();
        plain.extend_from_slice(&(state.values.len() as u32).to_le_bytes());
        for (k, v) in &state.values {
            put_bytes(&mut plain, k);
            plain.extend_from_slice(&v.to_le_bytes());
        }
        plain.extend_from_slice(&(state.erased.len() as u32).to_le_bytes());
        for pk in &state.erased {
            put_bytes(&mut plain, pk);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = 0x80 | ((ctx.partition as u8) & 0x3F);
        nonce[4..12].copy_from_slice(&ctx.position.lsn.0.to_be_bytes());
        let ring = self.keys.read().expect("key ring read lock");
        seal_snapshot_v2(&*ring, &FixedNonce(nonce), ctx, &plain, out).expect("seal v2 snapshot");
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<State, CodecError> {
        let ring = self.keys.read().expect("key ring read lock");
        let plain = open_snapshot_with_context(&*ring, ctx, bytes)
            .map_err(|e| CodecError::new(e.to_string()))?;
        let mut rest = plain.as_slice();
        let mut state = State::default();
        let n_vals = take_u32(&mut rest)? as usize;
        for _ in 0..n_vals {
            let k = take_bytes(&mut rest)?;
            let v = take_u64(&mut rest)?;
            state.values.insert(k, v);
        }
        let n_erased = take_u32(&mut rest)? as usize;
        for _ in 0..n_erased {
            state.erased.insert(take_bytes(&mut rest)?);
        }
        if !rest.is_empty() {
            return Err(CodecError::new("trailing snapshot bytes"));
        }
        Ok(state)
    }
}

fn build_node_key_store(tombstone_path: &Path) -> (Arc<RwLock<KeyRing>>, Arc<KeyRingEraseStore>) {
    let mut ring = KeyRing::new(
        DEPLOYMENT_KEY_ID,
        Algorithm::Aes256Gcm,
        &DEPLOYMENT_KEY_BYTES,
    )
    .unwrap();
    ring.add(TENANT_A_KEY_ID, Algorithm::Aes256Gcm, &TENANT_A_KEY_BYTES)
        .unwrap();
    ring.add(TENANT_B_KEY_ID, Algorithm::Aes256Gcm, &TENANT_B_KEY_BYTES)
        .unwrap();
    let ring = Arc::new(RwLock::new(ring));
    let store = KeyRingEraseStore::new(ring.clone())
        .with_tombstone_file(tombstone_path)
        .unwrap()
        .allow_unsealed_scopes(false);
    store.register_scope(TENANT_A, TENANT_A_KEY_ID);
    store.register_scope(TENANT_B, TENANT_B_KEY_ID);
    store.load_tombstones().expect("reload durable tombstones");
    (ring, Arc::new(store))
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

fn send_cmd(
    nodes: &[Option<Runtime<SealedTenantApp>>],
    key: &str,
    idem: u128,
    cmd: Cmd,
) -> (usize, Position, u64) {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out sending command {cmd:?} on {key}"
        );
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let call = node.handle().command_once(key, IdemKey(idem), cmd.clone());
        match call.wait_timeout(Duration::from_secs(2)) {
            Ok(Outcome::Accepted {
                position, reply, ..
            }) => return (at, position, reply),
            Ok(Outcome::Refused(refusal)) => {
                if refusal.code == RefusalCode::NotLeader
                    && let Some(leader) = refusal.leader
                    && usize::from(leader) < nodes.len()
                    && nodes[usize::from(leader)].is_some()
                {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(other) => panic!("unexpected command outcome on {key}: {other:?}"),
            Err(_) => {
                at = (at + 1) % nodes.len();
            }
        }
    }
}

fn send_query(nodes: &[Option<Runtime<SealedTenantApp>>], key: &str) -> Option<u64> {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "timed out querying {key}");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        match node
            .handle()
            .query(key, ())
            .wait_timeout(Duration::from_secs(2))
        {
            Ok(Outcome::Answer { answer, .. }) => return answer,
            Ok(Outcome::Refused(refusal)) => {
                if refusal.code == RefusalCode::NotLeader
                    && let Some(leader) = refusal.leader
                    && usize::from(leader) < nodes.len()
                    && nodes[usize::from(leader)].is_some()
                {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(other) => panic!("unexpected query outcome on {key}: {other:?}"),
            Err(_) => {
                at = (at + 1) % nodes.len();
            }
        }
    }
}

fn assert_sealing_refused_as_erased(ring: &RwLock<KeyRing>, key_id: u32, expected_by: Position) {
    let guard = ring.read().unwrap();
    let ctx = CodecCtx::new(
        0,
        b"tenant-a:probe",
        Position {
            partition: 0,
            lsn: Lsn(999),
        },
    );
    let mut out = Vec::new();
    let err = seal_v2_with_key(
        &*guard,
        key_id,
        &FixedNonce([7u8; NONCE_LEN]),
        AadContext::Fact(ctx),
        b"probe",
        &mut out,
    )
    .expect_err("sealing with tombstoned/destroyed key must fail");
    assert_eq!(
        err,
        SealV2Error::KeyErased {
            id: key_id,
            by: expected_by,
        }
    );
}

#[test]
fn group_runtime_tombstones_and_wipes_erased_scope_key_across_all_three_nodes_on_low_water() {
    let root = TempDir::new("group-low-water");
    let net = Net::new(3);
    let clock_base = SharedClockBase::new(1_700_000_000_000_000_000);

    let mut rings = Vec::new();
    let mut stores = Vec::new();
    let mut nodes = Vec::new();
    for me in 0..3u16 {
        let node_dir = root.path().join(format!("node-{me}"));
        let tomb_file = root.path().join(format!("tombstones-{me}.bin"));
        let (ring, store) = build_node_key_store(&tomb_file);
        let counter = Arc::new(AtomicU64::new(0));
        let app = SealedTenantApp::new(ring.clone(), me, counter);
        let mut gcfg = GroupConfig::new(41, me, 3, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.tune = quick;
        let erase_store: Arc<dyn EraseKeyStore> = store.clone();
        let rt = Runtime::builder(app)
            .partitions(1)
            .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
            .clock(clock_base.boot_clock())
            .erase_deadline(Duration::from_secs(600))
            .erase_key_store(erase_store)
            .dir(&node_dir)
            .group(gcfg, net.links(me))
            .start()
            .expect("start group node");
        rings.push(ring);
        stores.push(store);
        nodes.push(Some(rt));
    }

    let (_, _, r1) = send_cmd(&nodes, "tenant-a:k1", 1, Cmd::Put { value: 101 });
    assert_eq!(r1, 101);
    let (_, _, r2) = send_cmd(&nodes, "tenant-a:k2", 2, Cmd::Put { value: 202 });
    assert_eq!(r2, 202);
    let (_, _, r3) = send_cmd(&nodes, "tenant-b:k1", 3, Cmd::Put { value: 303 });
    assert_eq!(r3, 303);
    assert_eq!(send_query(&nodes, "tenant-a:k1"), Some(101));
    assert_eq!(send_query(&nodes, "tenant-b:k1"), Some(303));

    // Commit cryptographic erasure `q` for `tenant-a` under the surviving control scope.
    let (_, q_pos, _) = send_cmd(
        &nodes,
        "__control__:erase-a",
        4,
        Cmd::EraseScope {
            pk: TENANT_A.to_vec(),
        },
    );

    // Even with default `snapshot_every = 100_000` and zero subsequent writes,
    // every node's standby checkpoints past `q`, `replay_low_water` passes `q`
    // (propagated to backups via `Body::LowWater`), and all 3 nodes tombstone
    // AND wipe `TENANT_A_KEY_ID` long before the 600s `erase_deadline`.
    wait_until("all 3 nodes wipe tenant-a key on LowWaterPassed", || {
        (0..3).all(|i| {
            let lw = nodes[i]
                .as_ref()
                .and_then(|rt| rt.replay_low_water(0))
                .unwrap_or(Lsn::ZERO);
            let ring = rings[i].read().unwrap();
            lw > q_pos.lsn
                && !ring.contains(TENANT_A_KEY_ID)
                && ring.lookup_state(TENANT_A_KEY_ID) == KeyState::Erased { by: q_pos }
                && stores[i].is_scope_destroyed(TENANT_A, q_pos)
        })
    });

    for (i, ring_lock) in rings.iter().enumerate() {
        assert_sealing_refused_as_erased(ring_lock, TENANT_A_KEY_ID, q_pos);
        let ring = ring_lock.read().unwrap();
        assert!(
            ring.contains(TENANT_B_KEY_ID),
            "node {i} must keep surviving tenant-b key"
        );
    }

    assert_eq!(send_query(&nodes, "tenant-a:k1"), None);
    assert_eq!(send_query(&nodes, "tenant-a:k2"), None);
    assert_eq!(send_query(&nodes, "tenant-b:k1"), Some(303));
    let (_, _, r4) = send_cmd(&nodes, "tenant-b:k2", 5, Cmd::Put { value: 404 });
    assert_eq!(r4, 404);
    assert_eq!(send_query(&nodes, "tenant-b:k2"), Some(404));

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn group_runtime_destroys_key_at_deadline_across_restart_and_offline_member_installs_peer_snapshot()
{
    let root = TempDir::new("group-deadline-rule6");
    let net = Net::new(3);
    let clock_base = SharedClockBase::new(1_700_000_000_000_000_000);
    let erase_deadline = Duration::from_secs(60);

    let start_member = |me: u16,
                        new_group: bool,
                        tomb_path: &Path|
     -> (
        Runtime<SealedTenantApp>,
        Arc<RwLock<KeyRing>>,
        Arc<KeyRingEraseStore>,
        Arc<AtomicU64>,
    ) {
        let node_dir = root.path().join(format!("node-{me}"));
        let (ring, store) = build_node_key_store(tomb_path);
        let decoded = Arc::new(AtomicU64::new(0));
        let app = SealedTenantApp::new(ring.clone(), me, decoded.clone());
        let mut gcfg = GroupConfig::new(42, me, 3, GROUP_SEED);
        gcfg.new_group = new_group;
        gcfg.tune = quick;
        let erase_store: Arc<dyn EraseKeyStore> = store.clone();
        let rt = Runtime::builder(app)
            .partitions(1)
            .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
            .clock(clock_base.boot_clock())
            .erase_deadline(erase_deadline)
            .erase_key_store(erase_store)
            .dir(&node_dir)
            .group(gcfg, net.links(me))
            .start()
            .expect("start group member");
        (rt, ring, store, decoded)
    };

    let mut nodes: Vec<Option<Runtime<SealedTenantApp>>> = vec![None, None, None];
    let mut rings: Vec<Option<Arc<RwLock<KeyRing>>>> = vec![None, None, None];
    let mut stores: Vec<Option<Arc<KeyRingEraseStore>>> = vec![None, None, None];
    let mut decoded_counts: Vec<Option<Arc<AtomicU64>>> = vec![None, None, None];

    for me in 0..3u16 {
        let tomb = root.path().join(format!("tomb-{me}.bin"));
        let (rt, ring, store, dec) = start_member(me, true, &tomb);
        let idx = usize::from(me);
        nodes[idx] = Some(rt);
        rings[idx] = Some(ring);
        stores[idx] = Some(store);
        decoded_counts[idx] = Some(dec);
    }

    // Commit initial writes while all 3 nodes are online, then stop node 2 behind `q`.
    let (_, pre_a, _) = send_cmd(&nodes, "tenant-a:k1", 10, Cmd::Put { value: 11 });
    let (_, pre_b, _) = send_cmd(&nodes, "tenant-b:k1", 11, Cmd::Put { value: 22 });
    assert!(pre_b.lsn > pre_a.lsn);
    wait_until("node 2 applies initial tenant-a record", || {
        decoded_counts[2].as_ref().unwrap().load(Ordering::Acquire) >= 1
    });

    nodes[2].take().unwrap().shutdown();
    rings[2] = None;
    stores[2] = None;
    decoded_counts[2] = None;

    // While node 2 is offline, commit another tenant-a write followed by erasure `q` on `{0, 1}`.
    let (_, mid_a, _) = send_cmd(&nodes, "tenant-a:k2", 12, Cmd::Put { value: 33 });
    let (_, q_pos, _) = send_cmd(
        &nodes,
        "__control__:erase-a",
        13,
        Cmd::EraseScope {
            pk: TENANT_A.to_vec(),
        },
    );
    assert!(q_pos.lsn > mid_a.lsn);

    // Stage 1: `{0, 1}` durably commit `q`, immediately tombstoning `TENANT_A_KEY_ID`
    // (blocking new sealing) while retaining decryption material because offline
    // node 2 holds `replay_low_water <= q` and `erase_deadline` (60s) has not elapsed.
    wait_until("nodes 0 and 1 stage-1 tombstone tenant-a key", || {
        [0usize, 1].into_iter().all(|i| {
            let ring = rings[i].as_ref().unwrap().read().unwrap();
            ring.is_tombstoned(TENANT_A_KEY_ID) && ring.tombstone_of(TENANT_A_KEY_ID) == Some(q_pos)
        })
    });
    for i in [0usize, 1] {
        assert_sealing_refused_as_erased(rings[i].as_ref().unwrap(), TENANT_A_KEY_ID, q_pos);
        let ring = rings[i].as_ref().unwrap().read().unwrap();
        assert!(
            ring.contains(TENANT_A_KEY_ID),
            "node {i} must not wipe key before replay_low_water > q or erase_deadline"
        );
        assert!(
            !stores[i]
                .as_ref()
                .unwrap()
                .is_scope_destroyed(TENANT_A, q_pos),
            "node {i} key store must still report stage-1 before deadline"
        );
    }

    // Advance 15s (< 60s erase_deadline) and restart `{0, 1}` from disk (each with
    // a fresh BootClock starting `now()` at 0), verifying durable gate + tombstone
    // state reloads in Stage 1 without premature destruction.
    clock_base.advance(15_000 * MS);
    for i in [0usize, 1] {
        nodes[i].take().unwrap().shutdown();
    }
    for i in [0usize, 1] {
        net.restart(i);
    }
    for me in [0u16, 1] {
        let tomb = root.path().join(format!("tomb-{me}.bin"));
        let (rt, ring, store, dec) = start_member(me, false, &tomb);
        let idx = usize::from(me);
        nodes[idx] = Some(rt);
        rings[idx] = Some(ring);
        stores[idx] = Some(store);
        decoded_counts[idx] = Some(dec);
    }
    // Confirm `{0, 1}` form a live quorum after mid-deadline restart and still hold Stage 1.
    assert_eq!(send_query(&nodes, "tenant-b:k1"), Some(22));
    for i in [0usize, 1] {
        let ring = rings[i].as_ref().unwrap().read().unwrap();
        assert!(ring.is_tombstoned(TENANT_A_KEY_ID));
        assert!(
            ring.contains(TENANT_A_KEY_ID),
            "node {i} must still hold key at 15s < 60s erase_deadline after restart"
        );
    }

    // Advance another 50s (total 65s >= 60s erase_deadline): `{0, 1}` must wipe
    // `TENANT_A_KEY_ID` via `DeadlineElapsed` even though node 2 is still down!
    clock_base.advance(50_000 * MS);
    wait_until("nodes 0 and 1 wipe tenant-a key at erase_deadline", || {
        [0usize, 1].into_iter().all(|i| {
            let ring = rings[i].as_ref().unwrap().read().unwrap();
            !ring.contains(TENANT_A_KEY_ID)
                && ring.lookup_state(TENANT_A_KEY_ID) == KeyState::Erased { by: q_pos }
                && stores[i]
                    .as_ref()
                    .unwrap()
                    .is_scope_destroyed(TENANT_A, q_pos)
        })
    });

    // Now bring node 2 back online behind `q` after the cluster KMS / key store has
    // destroyed `TENANT_A_KEY_ID` at `q`. Node 2 MUST install a peer snapshot
    // `>= q` (`Rule 6`) instead of replaying pre-`q` `tenant-a:k2` across `q`.
    let tomb2 = root.path().join("tomb-2.bin");
    {
        let (_, store2) = build_node_key_store(&tomb2);
        store2
            .destroy_scope(TENANT_A, q_pos, KeyDestroyReason::DeadlineElapsed)
            .unwrap();
    }
    net.restart(2);
    let (rt2, ring2, store2, dec2) = start_member(2, false, &tomb2);
    assert!(!ring2.read().unwrap().contains(TENANT_A_KEY_ID));
    nodes[2] = Some(rt2);
    rings[2] = Some(ring2);
    stores[2] = Some(store2);
    decoded_counts[2] = Some(dec2);

    wait_until(
        "node 2 installs peer snapshot >= q and low water passes q",
        || {
            let installed = nodes[2]
                .as_ref()
                .and_then(|rt| rt.installed_snapshot_lsn(0))
                .unwrap_or(Lsn::ZERO);
            let primary_lw = (0..3)
                .filter_map(|i| nodes[i].as_ref()?.replay_low_water(0))
                .max()
                .unwrap_or(Lsn::ZERO);
            installed >= q_pos.lsn && primary_lw > q_pos.lsn
        },
    );
    assert_eq!(
        decoded_counts[2].as_ref().unwrap().load(Ordering::Acquire),
        0,
        "node 2 must jump past q via peer snapshot without replaying pre-q tenant-a facts"
    );

    // Commit a post-`q` write on `tenant-b`, then restart ALL 3 nodes from disk cleanly.
    let (_, _, r_post) = send_cmd(&nodes, "tenant-b:k2", 14, Cmd::Put { value: 44 });
    assert_eq!(r_post, 44);

    for slot in &mut nodes {
        slot.take().unwrap().shutdown();
    }
    for i in 0..3 {
        net.restart(i);
    }
    for me in 0..3u16 {
        let tomb = root.path().join(format!("tomb-{me}.bin"));
        let (rt, ring, store, dec) = start_member(me, false, &tomb);
        let idx = usize::from(me);
        nodes[idx] = Some(rt);
        rings[idx] = Some(ring);
        stores[idx] = Some(store);
        decoded_counts[idx] = Some(dec);
    }

    assert_eq!(send_query(&nodes, "tenant-a:k1"), None);
    assert_eq!(send_query(&nodes, "tenant-a:k2"), None);
    assert_eq!(send_query(&nodes, "tenant-b:k1"), Some(22));
    assert_eq!(send_query(&nodes, "tenant-b:k2"), Some(44));
    let (_, _, r_final) = send_cmd(&nodes, "tenant-b:k3", 15, Cmd::Put { value: 55 });
    assert_eq!(r_final, 55);
    assert_eq!(send_query(&nodes, "tenant-b:k3"), Some(55));
    for ring_opt in &rings {
        let ring = ring_opt.as_ref().unwrap().read().unwrap();
        assert!(!ring.contains(TENANT_A_KEY_ID));
        assert_eq!(
            ring.lookup_state(TENANT_A_KEY_ID),
            KeyState::Erased { by: q_pos }
        );
        assert!(ring.contains(TENANT_B_KEY_ID));
    }

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn single_node_runtime_tombstones_and_destroys_erased_scope_key_and_persists_across_restart() {
    let root = TempDir::new("single-node");
    let node_dir = root.path().join("node");
    let tomb_file = root.path().join("tombstones.bin");
    let clock_base = SharedClockBase::new(1_700_000_000_000_000_000);

    let (ring, store) = build_node_key_store(&tomb_file);
    let decoded = Arc::new(AtomicU64::new(0));
    let erase_store: Arc<dyn EraseKeyStore> = store.clone();
    let rt = Runtime::builder(SealedTenantApp::new(ring.clone(), 0, decoded))
        .partitions(1)
        .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
        .clock(clock_base.boot_clock())
        .erase_deadline(Duration::from_secs(600))
        .erase_key_store(erase_store)
        .dir(&node_dir)
        .start()
        .expect("start single-node runtime");

    match rt
        .handle()
        .command_once("tenant-a:k1", IdemKey(1), Cmd::Put { value: 77 })
        .wait()
    {
        Outcome::Accepted { reply, .. } => assert_eq!(reply, 77),
        other => panic!("expected Accepted, got {other:?}"),
    }
    match rt
        .handle()
        .command_once("tenant-b:k1", IdemKey(2), Cmd::Put { value: 88 })
        .wait()
    {
        Outcome::Accepted { reply, .. } => assert_eq!(reply, 88),
        other => panic!("expected Accepted, got {other:?}"),
    }
    let q_pos = match rt
        .handle()
        .command_once(
            "__control__:erase-a",
            IdemKey(3),
            Cmd::EraseScope {
                pk: TENANT_A.to_vec(),
            },
        )
        .wait()
    {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted erasure, got {other:?}"),
    };

    wait_until(
        "single-node wipes tenant-a key after post-erasure snapshot",
        || {
            let g = ring.read().unwrap();
            !g.contains(TENANT_A_KEY_ID)
                && g.lookup_state(TENANT_A_KEY_ID) == KeyState::Erased { by: q_pos }
                && store.is_scope_destroyed(TENANT_A, q_pos)
        },
    );
    assert_sealing_refused_as_erased(&ring, TENANT_A_KEY_ID, q_pos);
    rt.shutdown();

    // Restart from disk with a fresh KeyRing reloaded from `tombstones.bin`.
    let (ring2, store2) = build_node_key_store(&tomb_file);
    assert!(!ring2.read().unwrap().contains(TENANT_A_KEY_ID));
    let erase_store2: Arc<dyn EraseKeyStore> = store2.clone();
    let rt2 = Runtime::builder(SealedTenantApp::new(
        ring2.clone(),
        0,
        Arc::new(AtomicU64::new(0)),
    ))
    .partitions(1)
    .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
    .clock(clock_base.boot_clock())
    .erase_deadline(Duration::from_secs(600))
    .erase_key_store(erase_store2)
    .dir(&node_dir)
    .start()
    .expect("restart single-node runtime");

    match rt2.handle().query("tenant-a:k1", ()).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer, None),
        other => panic!("expected Answer(None), got {other:?}"),
    }
    match rt2.handle().query("tenant-b:k1", ()).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer, Some(88)),
        other => panic!("expected Answer(Some(88)), got {other:?}"),
    }
    rt2.shutdown();
}

#[derive(Clone, Debug)]
enum BlobEraseCmd {
    Attach(Vec<zr_core::BlobRef>),
    Erase(Vec<u8>),
    Tick,
}

#[derive(Clone, Debug)]
enum BlobEraseFact {
    Attached(Vec<zr_core::BlobRef>),
    Erase(Vec<u8>),
    Tick,
}

#[derive(Clone)]
struct BlobEraseApp;

impl App for BlobEraseApp {
    type State = BTreeMap<Vec<u8>, usize>;
    type Command = BlobEraseCmd;
    type Fact = BlobEraseFact;
    type Reply = usize;
    type Query = ();
    type Answer = Option<usize>;
    type Rejection = &'static str;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, _partition: PartitionId) -> Self::State {
        BTreeMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        cmd: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match cmd {
            BlobEraseCmd::Attach(refs) => {
                facts.push(BlobEraseFact::Attached(refs.clone()));
                Ok(refs.len())
            }
            BlobEraseCmd::Erase(pk) => {
                facts.push(BlobEraseFact::Erase(pk.clone()));
                Ok(0)
            }
            BlobEraseCmd::Tick => {
                facts.push(BlobEraseFact::Tick);
                Ok(0)
            }
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            BlobEraseFact::Attached(refs) => {
                state.insert(ctx.key.to_vec(), refs.len());
            }
            BlobEraseFact::Erase(pk) => {
                state.retain(|k, _| {
                    let prefix = k.split(|&b| b == b':').next().unwrap_or(k.as_slice());
                    prefix != pk.as_slice()
                });
            }
            BlobEraseFact::Tick => {}
        }
    }

    fn query(&self, state: &Self::State, (): &(), ctx: &QueryCtx<'_>) -> Self::Answer {
        state.get(ctx.key).copied()
    }

    fn blob_refs(&self, fact: &Self::Fact, out: &mut Vec<zr_core::BlobRef>) {
        if let BlobEraseFact::Attached(refs) = fact {
            out.extend_from_slice(refs);
        }
    }

    fn erases<'a>(&self, fact: &'a Self::Fact) -> Option<&'a [u8]> {
        match fact {
            BlobEraseFact::Erase(pk) => Some(pk.as_slice()),
            _ => None,
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            BlobEraseFact::Attached(refs) => {
                out.push(1);
                out.extend_from_slice(&(refs.len() as u32).to_le_bytes());
                for r in refs {
                    out.extend_from_slice(&r.hash);
                    out.extend_from_slice(&r.len.to_le_bytes());
                }
            }
            BlobEraseFact::Erase(pk) => {
                out.push(2);
                out.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                out.extend_from_slice(pk);
            }
            BlobEraseFact::Tick => out.push(3),
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty blob erase fact"))?;
        match tag {
            1 => {
                if rest.len() < 4 {
                    return Err(CodecError::new("short attach count"));
                }
                let count = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                let mut pos = 4usize;
                let mut refs = Vec::with_capacity(count);
                for _ in 0..count {
                    if pos + 40 > rest.len() {
                        return Err(CodecError::new("short blob ref"));
                    }
                    let hash: [u8; 32] = rest[pos..pos + 32].try_into().unwrap();
                    let len = u64::from_le_bytes(rest[pos + 32..pos + 40].try_into().unwrap());
                    refs.push(zr_core::BlobRef { hash, len });
                    pos += 40;
                }
                Ok(DecodeOutcome::Value(BlobEraseFact::Attached(refs)))
            }
            2 => {
                if rest.len() < 4 {
                    return Err(CodecError::new("short erase len"));
                }
                let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                if rest.len() != 4 + n {
                    return Err(CodecError::new("bad erase len"));
                }
                Ok(DecodeOutcome::Value(BlobEraseFact::Erase(
                    rest[4..].to_vec(),
                )))
            }
            3 => Ok(DecodeOutcome::Value(BlobEraseFact::Tick)),
            _ => Err(CodecError::new("unknown blob erase fact tag")),
        }
    }

    fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*reply as u64).to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        if bytes.len() != 8 {
            return Err(CodecError::new("bad reply len"));
        }
        Ok(DecodeOutcome::Value(
            u64::from_le_bytes(bytes.try_into().unwrap()) as usize,
        ))
    }

    fn snapshot(&self, state: &Self::State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.len() as u32).to_le_bytes());
        for (k, v) in state {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(*v as u64).to_le_bytes());
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        if bytes.len() < 4 {
            return Err(CodecError::new("short snapshot"));
        }
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let mut pos = 4usize;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            if pos + 4 > bytes.len() {
                return Err(CodecError::new("short snap key len"));
            }
            let klen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + klen + 8 > bytes.len() {
                return Err(CodecError::new("short snap entry"));
            }
            let k = bytes[pos..pos + klen].to_vec();
            pos += klen;
            let v = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            map.insert(k, v);
        }
        Ok(map)
    }
}

#[test]
fn prefix_rule_blob_erasure_removes_erased_tenant_blobs_and_keeps_shared_and_other_tenants_on_single_node_and_group()
 {
    use zero_rs_runtime::DirStorage;
    use zr_blob::{BlobConfig, FileBlobStore};
    use zr_io::{Faults, SimClock, SimDisk};

    let make_disk = |seed: u64| {
        let d = SimDisk::new(seed, SimClock::new(0));
        d.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        d
    };

    let only_a_bytes = Bytes::from_static(b"tenant-a-exclusive-blob-payload");
    let shared_bytes = Bytes::from_static(b"shared-between-tenant-a-and-b");
    let only_b_bytes = Bytes::from_static(b"tenant-b-exclusive-blob-payload");

    // Part A: Single-node runtime with PartitionRule::prefix(b':', 1) and FileBlobStore.
    {
        let clock_base = SharedClockBase::new(1_700_000_000_000 * MS);
        let disk = make_disk(27601);
        let blobs = FileBlobStore::open(disk.dir("blobs"), BlobConfig::default()).unwrap();
        let rt = Runtime::builder(BlobEraseApp)
            .partitions(1)
            .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
            .clock(clock_base.boot_clock())
            .storage(DirStorage::new(disk.dir("node")))
            .blobs(blobs)
            .configure(|c| {
                c.blob_ttl = Duration::from_millis(50);
                c.sweep_every = Duration::from_millis(15);
            })
            .start()
            .expect("start single-node blob erasure runtime");
        let h = rt.handle();
        let only_a = h.store_blob(only_a_bytes.clone()).wait().unwrap();
        let shared = h.store_blob(shared_bytes.clone()).wait().unwrap();
        let only_b = h.store_blob(only_b_bytes.clone()).wait().unwrap();

        assert!(matches!(
            h.command_once(
                "tenant-a:order-1",
                IdemKey(1),
                BlobEraseCmd::Attach(vec![only_a, shared])
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
        assert!(matches!(
            h.command_once(
                "tenant-b:order-1",
                IdemKey(2),
                BlobEraseCmd::Attach(vec![shared, only_b])
            )
            .wait(),
            Outcome::Accepted { .. }
        ));

        // Wait for the pin follower to reach the two attachment records, then advance
        // past `blob_ttl` so unpinned staging TTL alone would have expired them.
        wait_until("single-node pin follower catches up to attachments", || {
            rt.health().follower_lag.iter().all(|f| f.records == 0)
        });
        clock_base.advance(200 * MS);
        assert!(matches!(
            h.command_once("__tick__:1", IdemKey(3), BlobEraseCmd::Tick)
                .wait(),
            Outcome::Accepted { .. }
        ));
        wait_until("single-node pin follower catches up to tick 1", || {
            rt.health().follower_lag.iter().all(|f| f.records == 0)
        });
        assert_eq!(h.load_blob(only_a).wait().unwrap(), only_a_bytes);
        assert_eq!(h.load_blob(shared).wait().unwrap(), shared_bytes);
        assert_eq!(h.load_blob(only_b).wait().unwrap(), only_b_bytes);

        // Erase placement key `tenant-a`.
        assert!(matches!(
            h.command_once(
                "__control__:erase-a",
                IdemKey(4),
                BlobEraseCmd::Erase(TENANT_A.to_vec())
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
        wait_until("single-node pin follower processes erasure", || {
            rt.health().follower_lag.iter().all(|f| f.records == 0)
        });
        clock_base.advance(65_000 * MS);
        assert!(matches!(
            h.command_once("__tick__:2", IdemKey(5), BlobEraseCmd::Tick)
                .wait(),
            Outcome::Accepted { .. }
        ));
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut swept = false;
        while Instant::now() < deadline {
            clock_base.advance(30 * MS);
            if matches!(
                h.load_blob(only_a).wait(),
                Err(ref r) if r.code == RefusalCode::NotFound
            ) {
                swept = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if !swept {
            rt.shutdown();
            panic!(
                "single-node failed to sweep erased tenant-a exclusive blob under prefix PartitionRule"
            );
        }
        assert_eq!(h.load_blob(shared).wait().unwrap(), shared_bytes);
        assert_eq!(h.load_blob(only_b).wait().unwrap(), only_b_bytes);
        rt.shutdown();
    }

    // Part B: 3-node replication group with PartitionRule::prefix(b':', 1) and FileBlobStore.
    {
        let clock_base = SharedClockBase::new(1_700_000_000_000 * MS);
        let net = Net::new(3);
        let disks: Vec<SimDisk> = (0..3).map(|i| make_disk(27610 + i)).collect();
        let nodes: Vec<Runtime<BlobEraseApp>> = (0..3u16)
            .map(|me| {
                let blobs =
                    FileBlobStore::open(disks[usize::from(me)].dir("blobs"), BlobConfig::default())
                        .unwrap();
                let mut gcfg = GroupConfig::new(276, me, 3, GROUP_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick;
                gcfg.blob_copy_timeout = Duration::from_secs(5);
                Runtime::builder(BlobEraseApp)
                    .partitions(1)
                    .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
                    .clock(clock_base.boot_clock())
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .blobs(blobs)
                    .group(gcfg, net.links(me))
                    .configure(|c| {
                        c.blob_ttl = Duration::from_millis(50);
                        c.sweep_every = Duration::from_millis(15);
                    })
                    .start()
                    .expect("start group blob erasure node")
            })
            .collect();

        // Find primary by committing a tick and upload all 3 blobs there.
        let mut primary_idx = 0usize;
        wait_until("3-node group elects a primary", || {
            clock_base.advance(40 * MS);
            for (i, rt) in nodes.iter().enumerate() {
                if matches!(
                    rt.handle()
                        .command_once("__tick__:0", IdemKey(10), BlobEraseCmd::Tick)
                        .wait(),
                    Outcome::Accepted { .. }
                ) {
                    primary_idx = i;
                    return true;
                }
            }
            false
        });
        let ph = nodes[primary_idx].handle();
        let only_a = ph.store_blob(only_a_bytes.clone()).wait().unwrap();
        let shared = ph.store_blob(shared_bytes.clone()).wait().unwrap();
        let only_b = ph.store_blob(only_b_bytes.clone()).wait().unwrap();

        assert!(matches!(
            ph.command_once(
                "tenant-a:order-1",
                IdemKey(11),
                BlobEraseCmd::Attach(vec![only_a, shared])
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
        assert!(matches!(
            ph.command_once(
                "tenant-b:order-1",
                IdemKey(12),
                BlobEraseCmd::Attach(vec![shared, only_b])
            )
            .wait(),
            Outcome::Accepted { .. }
        ));

        wait_until("all 3 group members replicate and pin all 3 blobs", || {
            clock_base.advance(30 * MS);
            nodes.iter().all(|rt| {
                let h = rt.handle();
                rt.health().blobs_whole
                    && rt.health().blobs_wanted == 0
                    && rt.health().follower_lag.iter().all(|f| f.records == 0)
                    && h.load_blob(only_a).wait().as_ref() == Ok(&only_a_bytes)
                    && h.load_blob(shared).wait().as_ref() == Ok(&shared_bytes)
                    && h.load_blob(only_b).wait().as_ref() == Ok(&only_b_bytes)
            })
        });

        // Advance past `blob_ttl` and verify pins keep all 3 blobs alive on every member.
        clock_base.advance(200 * MS);
        assert!(matches!(
            ph.command_once("__tick__:1", IdemKey(13), BlobEraseCmd::Tick)
                .wait(),
            Outcome::Accepted { .. }
        ));
        for rt in &nodes {
            assert_eq!(rt.handle().load_blob(only_a).wait().unwrap(), only_a_bytes);
            assert_eq!(rt.handle().load_blob(shared).wait().unwrap(), shared_bytes);
            assert_eq!(rt.handle().load_blob(only_b).wait().unwrap(), only_b_bytes);
        }

        // Erase placement key `tenant-a`.
        assert!(matches!(
            ph.command_once(
                "__control__:erase-a",
                IdemKey(14),
                BlobEraseCmd::Erase(TENANT_A.to_vec())
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
        wait_until("all 3 group members process erasure", || {
            clock_base.advance(30 * MS);
            nodes
                .iter()
                .all(|rt| rt.health().follower_lag.iter().all(|f| f.records == 0))
        });
        clock_base.advance(65_000 * MS);
        wait_until("group commits post-expiry tick after clock jump", || {
            for rt in &nodes {
                if matches!(
                    rt.handle()
                        .command_once("__tick__:2", IdemKey(15), BlobEraseCmd::Tick)
                        .wait(),
                    Outcome::Accepted { .. }
                ) {
                    return true;
                }
            }
            false
        });
        wait_until("all 3 group members pin followers process tick 2", || {
            clock_base.advance(30 * MS);
            nodes
                .iter()
                .all(|rt| rt.health().follower_lag.iter().all(|f| f.records == 0))
        });

        // Trigger a sweep on every member using `shared` (not `only_a`, so an earlier
        // sweeper does not peer-fetch `only_a` back from a member that has not swept yet).
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut swept = false;
        while Instant::now() < deadline {
            clock_base.advance(40 * MS);
            for rt in &nodes {
                assert_eq!(rt.handle().load_blob(shared).wait().unwrap(), shared_bytes);
            }
            if (0..3).all(|i| {
                !disks[i]
                    .dir(&format!("blobs/{}", &only_a.hex()[..2]))
                    .list()
                    .unwrap_or_default()
                    .iter()
                    .any(|n| n.starts_with(&only_a.hex()))
                    && !disks[i]
                        .dir("blobs")
                        .list()
                        .unwrap_or_default()
                        .iter()
                        .any(|n| n.contains(&only_a.hex()))
            }) {
                swept = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if !swept {
            for rt in nodes {
                rt.shutdown();
            }
            panic!(
                "3-node group failed to sweep erased tenant-a exclusive blob under prefix PartitionRule"
            );
        }
        for rt in &nodes {
            let got = rt.handle().load_blob(only_a).wait();
            assert!(
                matches!(got, Err(ref r) if r.code == RefusalCode::NotFound),
                "expected NotFound for erased tenant-a blob, got {got:?}"
            );
            assert_eq!(rt.handle().load_blob(shared).wait().unwrap(), shared_bytes);
            assert_eq!(rt.handle().load_blob(only_b).wait().unwrap(), only_b_bytes);
        }
        for rt in nodes {
            rt.shutdown();
        }
    }
}

#[test]
fn single_node_checkpoint_between_p_and_q_persists_pending_erasures_and_enforces_rule_3_across_restart()
 {
    use std::sync::Condvar;
    use zero_rs_runtime::RuntimeError;
    use zr_engine::{EngineError, PENDING_ERASURES_FILE, validate_pending_erasures_file};

    struct GatedSealedApp {
        inner: SealedTenantApp,
        allow_decode: Option<Arc<(Mutex<bool>, Condvar)>>,
        max_snapshot_lsn: Option<Lsn>,
        omit_erases: bool,
    }

    impl App for GatedSealedApp {
        type State = State;
        type Command = Cmd;
        type Fact = Fact;
        type Reply = u64;
        type Query = ();
        type Answer = Option<u64>;
        type Rejection = &'static str;

        fn init(&self, partition: PartitionId) -> State {
            self.inner.init(partition)
        }

        fn decide(
            &self,
            state: &State,
            cmd: &Cmd,
            ctx: &DecideCtx<'_>,
            facts: &mut Vec<Fact>,
        ) -> Result<u64, &'static str> {
            self.inner.decide(state, cmd, ctx, facts)
        }

        fn apply(&self, state: &mut State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
            self.inner.apply(state, fact, ctx)
        }

        fn query(&self, state: &State, q: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
            self.inner.query(state, q, ctx)
        }

        fn erases<'a>(&self, fact: &'a Fact) -> Option<&'a [u8]> {
            if self.omit_erases {
                None
            } else {
                self.inner.erases(fact)
            }
        }

        fn encode_fact(&self, fact: &Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            self.inner.encode_fact(fact, ctx, out)
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Fact>, CodecError> {
            if let Some(gate) = &self.allow_decode {
                let (m, cv) = &**gate;
                let mut ready = lock(m);
                while !*ready {
                    ready = cv
                        .wait(ready)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
            self.inner.decode_fact(bytes, ctx)
        }

        fn encode_reply(&self, reply: &u64, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            self.inner.encode_reply(reply, ctx, out)
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            self.inner.decode_reply(bytes, ctx)
        }

        fn snapshot(&self, state: &State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            if self
                .max_snapshot_lsn
                .is_some_and(|max| ctx.position.lsn > max)
            {
                return false;
            }
            self.inner.snapshot(state, ctx, out)
        }

        fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<State, CodecError> {
            self.inner.restore(bytes, ctx)
        }
    }

    let root = TempDir::new("pending-erasures-restart");
    let node_dir = root.path().join("node");
    let tomb_file = root.path().join("tombstones.bin");
    let clock_base = SharedClockBase::new(1_700_000_000_000_000_000);

    let (ring, _store) = build_node_key_store(&tomb_file);
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let app = GatedSealedApp {
        inner: SealedTenantApp::new(ring.clone(), 0, Arc::new(AtomicU64::new(0))),
        allow_decode: Some(gate.clone()),
        max_snapshot_lsn: Some(Lsn(2)),
        omit_erases: false,
    };
    let rt = Runtime::builder(app)
        .partitions(1)
        .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
        .clock(clock_base.boot_clock())
        .dir(&node_dir)
        .configure(|c| {
            c.snapshot_every = 2;
            c.snapshot_on_shutdown = false;
        })
        .start()
        .expect("start single-node runtime");

    // Commit p = Lsn(1) (tenant-a), Lsn(2) (tenant-b, checkpoint point), and q = Lsn(3) (erase tenant-a)
    // while the snapshot standby is held behind Lsn(1).
    let p_pos = match rt
        .handle()
        .command_once("tenant-a:k1", IdemKey(1), Cmd::Put { value: 77 })
        .wait()
    {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted at p, got {other:?}"),
    };
    assert_eq!(p_pos.lsn, Lsn(1));
    match rt
        .handle()
        .command_once("tenant-b:k1", IdemKey(2), Cmd::Put { value: 88 })
        .wait()
    {
        Outcome::Accepted { position, .. } => assert_eq!(position.lsn, Lsn(2)),
        other => panic!("expected Accepted at Lsn(2), got {other:?}"),
    }
    let q_pos = match rt
        .handle()
        .command_once(
            "__control__:erase-a",
            IdemKey(3),
            Cmd::EraseScope {
                pk: TENANT_A.to_vec(),
            },
        )
        .wait()
    {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted at q, got {other:?}"),
    };
    assert_eq!(q_pos.lsn, Lsn(3));

    // Tombstone and wipe TENANT_A_KEY_ID at durable q while the standby is still behind q
    // so `open_with_context` decodes pre-q facts as `DecodeOutcome::Erased { by: q }`.
    ring.write()
        .unwrap()
        .tombstone(TENANT_A_KEY_ID, q_pos)
        .expect("tombstone tenant-a key at q");

    // Release standby replay: it decodes Lsn(1) as Erased { by: q }, records (Lsn(3), "tenant-a"),
    // and checkpoints at Lsn(2) (`snapshot_every == 2`), writing `pending_erasures.bin` beside it.
    {
        let (m, cv) = &*gate;
        *lock(m) = true;
        cv.notify_all();
    }

    let snap_dir = node_dir.join("p0000").join("snap");
    let pending_path = snap_dir.join(PENDING_ERASURES_FILE);
    wait_until(
        "standby writes checkpoint Lsn(2) and pending_erasures.bin",
        || {
            pending_path.exists()
                && fs::read_dir(&snap_dir).ok().is_some_and(|mut it| {
                    it.any(|e| {
                        e.ok()
                            .is_some_and(|e| e.file_name().to_string_lossy().ends_with(".snap"))
                    })
                })
        },
    );
    rt.shutdown();

    assert!(
        pending_path.exists(),
        "pending_erasures.bin must exist beside the checkpoint"
    );
    let snap_zr: Arc<dyn zr_io::Dir> =
        zr_io::StdDir::open(&snap_dir, zr_io::StdOptions::default()).unwrap();
    assert_eq!(
        validate_pending_erasures_file(&*snap_zr, PENDING_ERASURES_FILE, Lsn(2)).unwrap(),
        1,
        "pending_erasures.bin at checkpoint Lsn(2) must record 1 pending erasure for q = Lsn(3)"
    );

    // 1. Restart and replay a record at q = Lsn(3) that does NOT name `tenant-a`:
    // the partition MUST stop with the named missing-erasure error!
    let bad_app = GatedSealedApp {
        inner: SealedTenantApp::new(ring.clone(), 0, Arc::new(AtomicU64::new(0))),
        allow_decode: None,
        max_snapshot_lsn: None,
        omit_erases: true,
    };
    let res = Runtime::builder(bad_app)
        .partitions(1)
        .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
        .clock(clock_base.boot_clock())
        .dir(&node_dir)
        .configure(|c| {
            c.snapshot_every = 2;
            c.snapshot_on_shutdown = false;
        })
        .start();
    let Err(err) = res else {
        panic!("restart with missing erasure fact at q must fail startup");
    };
    match err {
        RuntimeError::Partition {
            partition: 0,
            error: EngineError::Record { lsn: Lsn(3), error },
        } => {
            let msg = error.to_string();
            assert!(
                msg.contains("missing erasure fact at partition 0 lsn 3"),
                "expected named missing-erasure error, got: {msg}"
            );
        }
        other => panic!("expected Partition(Record {{ lsn: 3, .. }}), got {other:?}"),
    }

    // 2. Restart with the genuine erasure fact naming `tenant-a` at q = Lsn(3):
    // Rule 3 passes and the partition serves cleanly.
    let good_app = GatedSealedApp {
        inner: SealedTenantApp::new(ring.clone(), 0, Arc::new(AtomicU64::new(0))),
        allow_decode: None,
        max_snapshot_lsn: None,
        omit_erases: false,
    };
    let rt2 = Runtime::builder(good_app)
        .partitions(1)
        .partition_rule(PartitionRule::prefix(b':', 1).unwrap())
        .clock(clock_base.boot_clock())
        .dir(&node_dir)
        .configure(|c| {
            c.snapshot_every = 2;
            c.snapshot_on_shutdown = false;
        })
        .start()
        .expect("restart with matching erasure fact at q succeeds");
    match rt2.handle().query("tenant-a:k1", ()).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer, None),
        other => panic!("expected Answer(None), got {other:?}"),
    }
    match rt2.handle().query("tenant-b:k1", ()).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer, Some(88)),
        other => panic!("expected Answer(Some(88)), got {other:?}"),
    }
    rt2.shutdown();
}
