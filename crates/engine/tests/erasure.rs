//! End-to-end cryptographic erasure tests across `Core`, `Engine`, `Replica`,
//! `ViewFollower`, `CatchUpFollower`, `BlobPinFollower`, `MemBlobStore`,
//! `FileBlobStore`, `PendingErasures` (`pending_erasures.bin`), and all three
//! `zr_seal::SealMode` policies.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zr_blob::{BlobConfig, FileBlobStore, MemBlobStore, verify_blobs};
use zr_core::{
    App, ApplyCtx, BlobRef, BlobStore, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey,
    Log, Lsn, PartitionId, PartitionRule, Position, Projection, Publish, QueryCtx, Records,
    SnapshotCtx, Timer, Timestamp, ViewBatch,
};
use zr_io::{Dir, StdDir, StdOptions};
use zr_seal::envelope::{AadContext, open_with_context, seal_v2_with_key};
use zr_seal::nonce::{NONCE_LEN, NonceSource};
use zr_seal::scope::{FactRole, GuardError, KeyChoice, SealMode, choose_fact_key};
use zr_seal::{Algorithm, KeyRing};
use zr_store::{MemSnapshotStore, MemViewStore};
use zr_testkit::MemLog;

use zero_rs_engine::{
    BlobPinFollower, BlobPins, Caller, CatchUpFollower, CaughtUp, Core, Delivery, Engine,
    EngineConfig, EngineError, Follower, Outcome, PENDING_ERASURES_FILE, PendingErasures, Replica,
    SharedBlobStore, SharedView, ViewFollower, validate_pending_erasures_file, view_checkpoint,
    view_get,
};

const PART: PartitionId = 3;
const SCOPE_KEY_T1: u32 = 101;
const SCOPE_KEY_T2: u32 = 102;
const DEPLOY_KEY: u32 = 999;

const SECRET_T1: [u8; 32] = [0xA1; 32];
const SECRET_T2: [u8; 32] = [0xB2; 32];
const SECRET_DEPLOY: [u8; 32] = [0xDE; 32];

const TAG_PLAIN: u8 = 0x00;
const TAG_SEALED: u8 = 0x01;

const FACT_WRITE: u8 = 1;
const FACT_ERASE: u8 = 2;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-engine-erasure-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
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

struct DetNonces {
    counter: AtomicU64,
}

impl DetNonces {
    fn new(start: u64) -> DetNonces {
        DetNonces {
            counter: AtomicU64::new(start),
        }
    }
}

impl NonceSource for DetNonces {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let mut out = [0u8; NONCE_LEN];
        out[0..4].copy_from_slice(b"ERAS");
        out[4..12].copy_from_slice(&n.to_be_bytes());
        Some(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeCmd {
    Write {
        value: u64,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    Erase {
        placement_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeFact {
    Written {
        value: u64,
        blobs: Vec<BlobRef>,
        timer: Option<(u64, Timestamp)>,
    },
    Erased {
        placement_key: Vec<u8>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScopeState {
    partition: PartitionId,
    values: BTreeMap<Vec<u8>, u64>,
}

/// Scope-aware test application that supports all three `SealMode` policies
/// using `zr_seal::scope::choose_fact_key` and context-bound v2 envelopes.
#[derive(Clone)]
struct ScopeEraseApp {
    mode: SealMode,
    rule: PartitionRule,
    keys: Arc<KeyRing>,
    nonces: Arc<DetNonces>,
    /// Optional forced `DecodeOutcome::Erased { by }` override for bogus-erasure
    /// negative tests.
    force_erased: Option<(Lsn, Position)>,
}

impl ScopeEraseApp {
    fn new(mode: SealMode, rule: PartitionRule, keys: KeyRing) -> ScopeEraseApp {
        ScopeEraseApp {
            mode,
            rule,
            keys: Arc::new(keys),
            nonces: Arc::new(DetNonces::new(1)),
            force_erased: None,
        }
    }

    fn with_keys(&self, keys: KeyRing) -> ScopeEraseApp {
        ScopeEraseApp {
            mode: self.mode,
            rule: self.rule,
            keys: Arc::new(keys),
            nonces: Arc::clone(&self.nonces),
            force_erased: self.force_erased,
        }
    }

    fn scope_key_for(&self, routing_key: &[u8]) -> Option<u32> {
        match self.rule.placement_key(routing_key) {
            Ok(b"t1") => Some(SCOPE_KEY_T1),
            Ok(b"t2") => Some(SCOPE_KEY_T2),
            _ => None,
        }
    }

    fn seal_or_plain(
        &self,
        choice: KeyChoice,
        aad: AadContext<'_>,
        plain: &[u8],
        out: &mut Vec<u8>,
    ) {
        match choice {
            KeyChoice::Plain => {
                out.push(TAG_PLAIN);
                out.extend_from_slice(plain);
            }
            KeyChoice::Key(key_id) => {
                out.push(TAG_SEALED);
                seal_v2_with_key(
                    self.keys.as_ref(),
                    key_id,
                    self.nonces.as_ref(),
                    aad,
                    plain,
                    out,
                )
                .expect("valid v2 seal");
            }
            _ => panic!("unexpected key choice"),
        }
    }

    fn open_or_plain(
        &self,
        aad: AadContext<'_>,
        bytes: &[u8],
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty encoded item"))?;
        match tag {
            TAG_PLAIN => Ok(DecodeOutcome::Value(rest.to_vec())),
            TAG_SEALED => open_with_context(self.keys.as_ref(), aad, rest)
                .map_err(|e| CodecError::new(format!("seal open failed: {e}"))),
            other => Err(CodecError::new(format!("unknown envelope tag {other}"))),
        }
    }
}

fn encode_fact_plain(fact: &ScopeFact, out: &mut Vec<u8>) {
    match fact {
        ScopeFact::Written {
            value,
            blobs,
            timer,
        } => {
            out.push(FACT_WRITE);
            out.extend_from_slice(&value.to_le_bytes());
            out.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
            for b in blobs {
                out.extend_from_slice(&b.hash);
                out.extend_from_slice(&b.len.to_le_bytes());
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
        ScopeFact::Erased { placement_key } => {
            out.push(FACT_ERASE);
            out.extend_from_slice(&(placement_key.len() as u32).to_le_bytes());
            out.extend_from_slice(placement_key);
        }
    }
}

fn decode_fact_plain(bytes: &[u8]) -> Result<ScopeFact, CodecError> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| CodecError::new("empty fact"))?;
    match tag {
        FACT_WRITE => {
            if rest.len() < 12 {
                return Err(CodecError::new("truncated write fact"));
            }
            let value = u64::from_le_bytes(rest[0..8].try_into().unwrap());
            let nblobs = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
            let mut at = 12usize;
            let mut blobs = Vec::with_capacity(nblobs);
            for _ in 0..nblobs {
                let hash: [u8; 32] = rest
                    .get(at..at + 32)
                    .ok_or_else(|| CodecError::new("truncated blob hash"))?
                    .try_into()
                    .unwrap();
                at += 32;
                let len = u64::from_le_bytes(
                    rest.get(at..at + 8)
                        .ok_or_else(|| CodecError::new("truncated blob len"))?
                        .try_into()
                        .unwrap(),
                );
                at += 8;
                blobs.push(BlobRef { hash, len });
            }
            let has_timer = *rest
                .get(at)
                .ok_or_else(|| CodecError::new("truncated timer flag"))?;
            at += 1;
            let timer = if has_timer == 1 {
                let id = u64::from_le_bytes(
                    rest.get(at..at + 8)
                        .ok_or_else(|| CodecError::new("truncated timer id"))?
                        .try_into()
                        .unwrap(),
                );
                at += 8;
                let due = u64::from_le_bytes(
                    rest.get(at..at + 8)
                        .ok_or_else(|| CodecError::new("truncated timer due"))?
                        .try_into()
                        .unwrap(),
                );
                at += 8;
                Some((id, Timestamp(due)))
            } else {
                None
            };
            if at != rest.len() {
                return Err(CodecError::new("trailing write fact bytes"));
            }
            Ok(ScopeFact::Written {
                value,
                blobs,
                timer,
            })
        }
        FACT_ERASE => {
            if rest.len() < 4 {
                return Err(CodecError::new("truncated erase fact"));
            }
            let klen = u32::from_le_bytes(rest[0..4].try_into().unwrap()) as usize;
            if rest.len() != 4 + klen {
                return Err(CodecError::new("bad erase placement key length"));
            }
            Ok(ScopeFact::Erased {
                placement_key: rest[4..4 + klen].to_vec(),
            })
        }
        other => Err(CodecError::new(format!("unknown fact tag {other}"))),
    }
}

impl App for ScopeEraseApp {
    type Command = ScopeCmd;
    type Query = ();
    type Fact = ScopeFact;
    type Reply = u64;
    type Answer = Option<u64>;
    type Rejection = ();
    type State = ScopeState;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, partition: PartitionId) -> ScopeState {
        ScopeState {
            partition,
            values: BTreeMap::new(),
        }
    }

    fn decide(
        &self,
        _state: &ScopeState,
        command: &ScopeCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<ScopeFact>,
    ) -> Result<u64, ()> {
        match command {
            ScopeCmd::Write {
                value,
                blobs,
                timer,
            } => {
                facts.push(ScopeFact::Written {
                    value: *value,
                    blobs: blobs.clone(),
                    timer: *timer,
                });
                Ok(*value)
            }
            ScopeCmd::Erase { placement_key } => {
                facts.push(ScopeFact::Erased {
                    placement_key: placement_key.clone(),
                });
                Ok(0)
            }
        }
    }

    fn apply(&self, state: &mut ScopeState, fact: &ScopeFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            ScopeFact::Written { value, timer, .. } => {
                state.values.insert(ctx.key.to_vec(), *value);
                if let Some((id, due)) = *timer {
                    ctx.timers
                        .set(Timer::new(id, due, ctx.key.to_vec(), b"tick".to_vec()));
                }
            }
            ScopeFact::Erased { placement_key } => {
                state.values.retain(|k, _| {
                    self.rule.placement_key(k).ok() != Some(placement_key.as_slice())
                });
            }
        }
    }

    fn query(&self, state: &ScopeState, _query: &(), ctx: &QueryCtx<'_>) -> Option<u64> {
        state.values.get(ctx.key).copied()
    }

    fn publish(&self, key: &[u8], fact: &ScopeFact, out: &mut Publish<'_>) {
        if let ScopeFact::Written { value, .. } = fact {
            out.push(key, &value.to_le_bytes());
        }
    }

    fn blob_refs(&self, fact: &ScopeFact, out: &mut Vec<BlobRef>) {
        if let ScopeFact::Written { blobs, .. } = fact {
            out.extend_from_slice(blobs);
        }
    }

    fn erases<'a>(&self, fact: &'a ScopeFact) -> Option<&'a [u8]> {
        match fact {
            ScopeFact::Erased { placement_key } => Some(placement_key.as_slice()),
            ScopeFact::Written { .. } => None,
        }
    }

    fn encode_fact(&self, fact: &ScopeFact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let scope_key = self.scope_key_for(ctx.key);
        let role = match fact {
            ScopeFact::Written { .. } => FactRole::ScopeLocal,
            ScopeFact::Erased { placement_key } => {
                let erased_scope_key = match placement_key.as_slice() {
                    b"t1" => Some(SCOPE_KEY_T1),
                    b"t2" => Some(SCOPE_KEY_T2),
                    _ => None,
                };
                FactRole::Erasure { erased_scope_key }
            }
        };
        let choice = choose_fact_key(self.mode, scope_key, role).expect("valid key selection");
        let mut plain = Vec::new();
        encode_fact_plain(fact, &mut plain);
        self.seal_or_plain(choice, AadContext::Fact(*ctx), &plain, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<ScopeFact>, CodecError> {
        if let Some((lsn, by)) = self.force_erased
            && ctx.position.lsn == lsn
        {
            return Ok(DecodeOutcome::Erased { by });
        }
        match self.open_or_plain(AadContext::Fact(*ctx), bytes)? {
            DecodeOutcome::Value(plain) => Ok(DecodeOutcome::Value(decode_fact_plain(&plain)?)),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unknown decode outcome")),
        }
    }

    fn encode_reply(&self, reply: &u64, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let scope_key = self.scope_key_for(ctx.key);
        let role = if ctx.key.ends_with(b":erase") {
            FactRole::Erasure {
                erased_scope_key: scope_key,
            }
        } else {
            FactRole::ScopeLocal
        };
        let choice =
            choose_fact_key(self.mode, scope_key, role).expect("valid reply key selection");
        self.seal_or_plain(choice, AadContext::Reply(*ctx), &reply.to_le_bytes(), out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        match self.open_or_plain(AadContext::Reply(*ctx), bytes)? {
            DecodeOutcome::Value(plain) => {
                let arr: [u8; 8] = plain
                    .try_into()
                    .map_err(|_| CodecError::new("expected 8-byte reply"))?;
                Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
            }
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unknown decode outcome")),
        }
    }

    fn snapshot(&self, state: &ScopeState, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        let _ = ctx;
        out.extend_from_slice(&state.partition.to_le_bytes());
        out.extend_from_slice(&(state.values.len() as u32).to_le_bytes());
        for (k, v) in &state.values {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&v.to_le_bytes());
        }
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<ScopeState, CodecError> {
        if bytes.len() < 8 {
            return Err(CodecError::new("truncated snapshot"));
        }
        let partition = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if partition != ctx.partition {
            return Err(CodecError::new("snapshot partition mismatch"));
        }
        let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let mut at = 8usize;
        let mut values = BTreeMap::new();
        for _ in 0..count {
            let klen = u32::from_le_bytes(
                bytes
                    .get(at..at + 4)
                    .ok_or_else(|| CodecError::new("truncated key len"))?
                    .try_into()
                    .unwrap(),
            ) as usize;
            at += 4;
            let key = bytes
                .get(at..at + klen)
                .ok_or_else(|| CodecError::new("truncated key"))?
                .to_vec();
            at += klen;
            let value = u64::from_le_bytes(
                bytes
                    .get(at..at + 8)
                    .ok_or_else(|| CodecError::new("truncated value"))?
                    .try_into()
                    .unwrap(),
            );
            at += 8;
            values.insert(key, value);
        }
        if at != bytes.len() {
            return Err(CodecError::new("trailing snapshot bytes"));
        }
        Ok(ScopeState { partition, values })
    }
}

struct ScopeView;

impl Projection<ScopeEraseApp> for ScopeView {
    fn name(&self) -> &str {
        "scope-values"
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &ScopeFact,
        out: &mut ViewBatch,
    ) {
        match fact {
            ScopeFact::Written { value, .. } => {
                out.put(key.to_vec(), value.to_le_bytes().to_vec());
            }
            ScopeFact::Erased { placement_key } => {
                // Remove known keys under this placement key.
                let mut k = placement_key.clone();
                k.extend_from_slice(b":acct");
                out.delete(k);
                let mut k2 = placement_key.clone();
                k2.extend_from_slice(b":job");
                out.delete(k2);
            }
        }
    }
}

fn make_ring() -> KeyRing {
    let mut ring = KeyRing::new(DEPLOY_KEY, Algorithm::Aes256Gcm, &SECRET_DEPLOY).unwrap();
    ring.add(SCOPE_KEY_T1, Algorithm::Aes256Gcm, &SECRET_T1)
        .unwrap();
    ring.add(SCOPE_KEY_T2, Algorithm::ChaCha20Poly1305, &SECRET_T2)
        .unwrap();
    ring
}

fn settle<A: App>(e: &mut Engine<A, u64, ()>) -> Vec<(u64, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..1_000 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        if e.is_idle() {
            return out;
        }
    }
    panic!("engine never became idle");
}

fn stage_mem_blob(store: &mut MemBlobStore, payload: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, payload).unwrap();
    store.finish_staged(id, Timestamp(100_000)).unwrap()
}

fn shared_mem_store(store: &MemBlobStore) -> SharedBlobStore {
    Arc::new(Mutex::new(Box::new(store.clone()) as Box<dyn BlobStore>))
}

#[test]
fn all_three_sealing_modes_decode_and_apply_erasure_record_after_scope_key_destroyed() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();

    // Verify non-self-destroying guard refuses colliding deployment_key.
    assert_eq!(
        choose_fact_key(
            SealMode::AllScope {
                deployment_key: SCOPE_KEY_T1,
            },
            Some(SCOPE_KEY_T1),
            FactRole::Erasure {
                erased_scope_key: Some(SCOPE_KEY_T1),
            },
        ),
        Err(GuardError::DeploymentKeyMatchesScope {
            key_id: SCOPE_KEY_T1,
        })
    );

    let modes = [
        SealMode::PartialScope {
            deployment_key: Some(DEPLOY_KEY),
        },
        SealMode::PartialScope {
            deployment_key: None,
        },
        SealMode::AllScope {
            deployment_key: DEPLOY_KEY,
        },
        SealMode::Unsealed,
    ];

    for mode in modes {
        let log = MemLog::new();
        let mut blobs_live = MemBlobStore::new();
        let b_only_t1 = stage_mem_blob(&mut blobs_live, b"t1-only-blob");
        let b_shared = stage_mem_blob(&mut blobs_live, b"shared-t1-t2-blob");
        let b_only_t2 = stage_mem_blob(&mut blobs_live, b"t2-only-blob");

        let app_live = Arc::new(ScopeEraseApp::new(mode, rule, make_ring()));
        let cfg = EngineConfig {
            partition: PART,
            partition_rule: rule,
            idem_entries: 16,
            idem_bytes: 1 << 20,
            ..EngineConfig::default()
        };
        let mut e: Engine<ScopeEraseApp, u64, ()> = Engine::open(
            Arc::clone(&app_live),
            (),
            Box::new(log.clone()),
            None,
            cfg.clone(),
        )
        .unwrap();
        e.set_time(Timestamp(1_000));

        // LSN 1: t1:acct writes value 10, sets timer 1, pins b_only_t1 + b_shared.
        e.command(
            1,
            &Caller::key(b"t1:acct"),
            Some(IdemKey(1001)),
            ScopeCmd::Write {
                value: 10,
                blobs: vec![b_only_t1, b_shared],
                timer: Some((1, Timestamp(50_000))),
            },
        );
        let o1 = settle(&mut e);
        assert!(matches!(
            o1[0].1,
            Outcome::Accepted {
                position: Position {
                    partition: PART,
                    lsn: Lsn(1)
                },
                reply: 10,
                duplicate: false
            }
        ));

        // LSN 2: t1:job writes value 20, sets timer 2.
        e.command(
            2,
            &Caller::key(b"t1:job"),
            Some(IdemKey(1002)),
            ScopeCmd::Write {
                value: 20,
                blobs: Vec::new(),
                timer: Some((2, Timestamp(60_000))),
            },
        );
        let _ = settle(&mut e);

        // LSN 3: t2:acct writes value 30, sets timer 3, pins b_shared + b_only_t2.
        e.command(
            3,
            &Caller::key(b"t2:acct"),
            Some(IdemKey(2001)),
            ScopeCmd::Write {
                value: 30,
                blobs: vec![b_shared, b_only_t2],
                timer: Some((3, Timestamp(70_000))),
            },
        );
        let _ = settle(&mut e);

        // LSN 4 (q): erase placement key `t1`!
        e.command(
            4,
            &Caller::key(b"t1:erase"),
            Some(IdemKey(9001)),
            ScopeCmd::Erase {
                placement_key: b"t1".to_vec(),
            },
        );
        let o4 = settle(&mut e);
        assert!(matches!(
            o4[0].1,
            Outcome::Accepted {
                position: Position {
                    partition: PART,
                    lsn: Lsn(4)
                },
                reply: 0,
                duplicate: false
            }
        ));

        // LSN 5: post-q write on surviving placement key `t2:acct`.
        e.command(
            5,
            &Caller::key(b"t2:acct"),
            Some(IdemKey(2002)),
            ScopeCmd::Write {
                value: 35,
                blobs: Vec::new(),
                timer: None,
            },
        );
        let _ = settle(&mut e);

        // Repeating pre-q idempotent command on erased scope returns ReplyErased
        // even on the live engine (which still has the key in memory!).
        e.command(
            6,
            &Caller::key(b"t1:acct"),
            Some(IdemKey(1001)),
            ScopeCmd::Write {
                value: 10,
                blobs: vec![b_only_t1, b_shared],
                timer: Some((1, Timestamp(50_000))),
            },
        );
        let o6 = settle(&mut e);
        assert_eq!(
            o6[0].1,
            Outcome::ReplyErased {
                position: Position {
                    partition: PART,
                    lsn: Lsn(1),
                },
            },
            "mode={mode:?}"
        );

        // Surviving placement key `t2:acct` repeat still returns Accepted duplicate.
        e.command(
            7,
            &Caller::key(b"t2:acct"),
            Some(IdemKey(2001)),
            ScopeCmd::Write {
                value: 30,
                blobs: vec![b_shared, b_only_t2],
                timer: Some((3, Timestamp(70_000))),
            },
        );
        let o7 = settle(&mut e);
        assert!(matches!(
            o7[0].1,
            Outcome::Accepted {
                reply: 30,
                duplicate: true,
                ..
            }
        ));

        // Destroy SCOPE_KEY_T1 at q = (PART, 4) in a separate KeyRing.
        let mut destroyed_ring = make_ring();
        destroyed_ring
            .tombstone(
                SCOPE_KEY_T1,
                Position {
                    partition: PART,
                    lsn: Lsn(4),
                },
            )
            .unwrap();
        let app_no_key = Arc::new(app_live.with_keys(destroyed_ring));

        // Replay from LSN 0 WITH key vs WITHOUT key and compare saved partition
        // bytes at q (LSN 4) and after q (LSN 5)!
        let mut core_with = Core::new(
            Arc::clone(&app_live),
            PART,
            cfg.idem_entries,
            cfg.idem_bytes,
        )
        .with_partition_rule(rule);
        let mut core_without = Core::new(
            Arc::clone(&app_no_key),
            PART,
            cfg.idem_entries,
            cfg.idem_bytes,
        )
        .with_partition_rule(rule);

        let mut reader = log.reopen().reader().unwrap();
        let mut records = Vec::new();
        let _ = reader
            .read(Lsn(1), 16, &mut |lsn, payload| {
                records.push((lsn, payload.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(records.len(), 5);

        for (lsn, payload) in &records {
            core_with.apply_record(*lsn, payload).unwrap();
            core_without.apply_record(*lsn, payload).unwrap();
            if *lsn == Lsn(4) || *lsn == Lsn(5) {
                let mut snap_with = Vec::new();
                let mut snap_without = Vec::new();
                assert!(core_with.snapshot(&mut snap_with));
                assert!(core_without.snapshot(&mut snap_without));
                assert_eq!(
                    snap_with, snap_without,
                    "saved partition diverged at {lsn} in mode {mode:?}"
                );
                assert!(core_with.pending_erasures().is_empty());
                assert!(core_without.pending_erasures().is_empty());
                assert_eq!(core_with.timers(), 1);
                assert!(core_with.timer(1).is_none());
                assert!(core_with.timer(2).is_none());
                assert!(core_with.timer(3).is_some());
            }
        }

        // V6 snapshot round-trip preserves ReplyErased watermark on restored Engine
        // opened WITHOUT SCOPE_KEY_T1.
        let mut snap_at_5 = Vec::new();
        assert!(core_without.snapshot(&mut snap_at_5));
        assert_eq!(&snap_at_5[0..8], b"ZRSNAP\0\x06");

        let mut e_restored: Engine<ScopeEraseApp, u64, ()> = Engine::open(
            Arc::clone(&app_no_key),
            (),
            Box::new(log.reopen()),
            Some((Lsn(5), &snap_at_5)),
            cfg.clone(),
        )
        .unwrap();
        e_restored.set_time(Timestamp(2_000));
        e_restored.command(
            10,
            &Caller::key(b"t1:acct"),
            Some(IdemKey(1001)),
            ScopeCmd::Write {
                value: 10,
                blobs: Vec::new(),
                timer: None,
            },
        );
        let o10 = settle(&mut e_restored);
        assert_eq!(
            o10[0].1,
            Outcome::ReplyErased {
                position: Position {
                    partition: PART,
                    lsn: Lsn(1),
                },
            }
        );

        // BlobPinFollower WITH key vs WITHOUT key converge byte-for-byte on
        // pin_entries_snapshot, release b_only_t1, and keep b_shared + b_only_t2.
        let mut blobs_with = MemBlobStore::new();
        let mut blobs_without = MemBlobStore::new();
        for payload in [
            &b"t1-only-blob"[..],
            &b"shared-t1-t2-blob"[..],
            &b"t2-only-blob"[..],
        ] {
            let _ = stage_mem_blob(&mut blobs_with, payload);
            let _ = stage_mem_blob(&mut blobs_without, payload);
        }
        let pins_a = Arc::new(BlobPins::new(PART + 1));
        let pins_b = Arc::new(BlobPins::new(PART + 1));
        let mut pf_with = BlobPinFollower::new(
            Arc::clone(&app_live),
            PART,
            shared_mem_store(&blobs_with),
            log.reopen().reader().unwrap(),
            pins_a,
            log.reopen().first(),
        )
        .unwrap()
        .with_partition_rule(rule);
        let mut pf_without = BlobPinFollower::new(
            Arc::clone(&app_no_key),
            PART,
            shared_mem_store(&blobs_without),
            log.reopen().reader().unwrap(),
            pins_b,
            log.reopen().first(),
        )
        .unwrap()
        .with_partition_rule(rule);
        while pf_with.step().unwrap() {}
        while pf_without.step().unwrap() {}
        assert_eq!(pf_with.pinned_to(), Lsn(5));
        assert_eq!(pf_without.pinned_to(), Lsn(5));
        assert_eq!(
            blobs_with.pin_entries_snapshot(PART).unwrap(),
            blobs_without.pin_entries_snapshot(PART).unwrap(),
            "blob pins diverged in mode {mode:?}"
        );
        // The released blob goes at the next sweep past the time it is held
        // until.
        assert!(blobs_with.contains(&b_only_t1).unwrap());
        blobs_with.sweep(Timestamp(u64::MAX), 16).unwrap();
        assert!(!blobs_with.contains(&b_only_t1).unwrap());
        assert!(blobs_with.contains(&b_shared).unwrap());
        assert!(blobs_with.contains(&b_only_t2).unwrap());

        // ViewFollower WITH key vs WITHOUT key end at identical view state.
        let view_with = SharedView::new(Box::new(MemViewStore::new()));
        let view_without = SharedView::new(Box::new(MemViewStore::new()));
        let mut vf_with = ViewFollower::new(
            Arc::clone(&app_live),
            PART,
            Box::new(ScopeView),
            view_with.clone(),
            log.reopen().reader().unwrap(),
        );
        let mut vf_without = ViewFollower::new(
            Arc::clone(&app_no_key),
            PART,
            Box::new(ScopeView),
            view_without.clone(),
            log.reopen().reader().unwrap(),
        );
        while vf_with.step().unwrap() {}
        while vf_without.step().unwrap() {}
        assert_eq!(view_checkpoint(&view_with), Lsn(5));
        assert_eq!(view_checkpoint(&view_without), Lsn(5));
        assert_eq!(view_get(&view_with, b"t1:acct").unwrap(), None);
        assert_eq!(view_get(&view_without, b"t1:acct").unwrap(), None);
        assert_eq!(
            view_get(&view_with, b"t2:acct").unwrap(),
            Some(35u64.to_le_bytes().to_vec())
        );
        assert_eq!(
            view_get(&view_without, b"t2:acct").unwrap(),
            Some(35u64.to_le_bytes().to_vec())
        );

        // CatchUpFollower without SCOPE_KEY_T1 skips erased pre-q facts for t1
        // while delivering t2's facts.
        let mut cf: CatchUpFollower<u64> = CatchUpFollower::new(vec![e_restored.reader().unwrap()]);
        e_restored.subscribe_after(
            701,
            b"t1:acct",
            Position {
                partition: PART,
                lsn: Lsn::ZERO,
            },
        );
        e_restored.subscribe_after(
            702,
            b"t2:acct",
            Position {
                partition: PART,
                lsn: Lsn::ZERO,
            },
        );
        let _ = settle(&mut e_restored);
        let mut pushed_t1 = Vec::new();
        let mut pushed_t2 = Vec::new();
        for _ in 0..100 {
            e_restored.tick();
            while e_restored.next_outcome().is_some() {}
            while let Some(part) = e_restored.take_catch_up() {
                cf.add(part);
            }
            while cf.step(app_no_key.as_ref(), &mut |tok, _key, place, body| {
                if *tok == 701 {
                    pushed_t1.push((place.lsn(), body.to_vec()));
                } else if *tok == 702 {
                    pushed_t2.push((place.lsn(), body.to_vec()));
                }
                Delivery::Taken
            }) {}
            while let Some((id, through, how)) = cf.take_done() {
                assert_eq!(how, CaughtUp::Done);
                e_restored.caught_up(id, through, how);
            }
            if e_restored.is_idle() && cf.is_empty() {
                break;
            }
        }
        if !matches!(mode, SealMode::Unsealed) {
            assert!(
                pushed_t1.is_empty(),
                "sealed erased pre-q facts must be skipped in catch-up for mode {mode:?}"
            );
        }
        assert_eq!(
            pushed_t2,
            vec![
                (Lsn(3), 30u64.to_le_bytes().to_vec()),
                (Lsn(5), 35u64.to_le_bytes().to_vec()),
            ]
        );
    }
}

#[test]
fn file_blob_store_placement_key_pins_survive_reopen_verify_and_converge_on_erasure() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let mode = SealMode::AllScope {
        deployment_key: DEPLOY_KEY,
    };
    let dir_a = TempDir::new("file-blobs-a");
    let dir_b = TempDir::new("file-blobs-b");
    let std_a = StdDir::open(dir_a.path(), StdOptions::default()).unwrap();
    let std_b = StdDir::open(dir_b.path(), StdOptions::default()).unwrap();
    let mut store_a = FileBlobStore::open(std_a.clone(), BlobConfig::default()).unwrap();
    let mut store_b = FileBlobStore::open(std_b.clone(), BlobConfig::default()).unwrap();

    let stage_file = |s: &mut FileBlobStore, data: &[u8]| -> BlobRef {
        let id = s.begin().unwrap();
        s.write(id, data).unwrap();
        s.finish_staged(id, Timestamp(100_000)).unwrap()
    };
    let b_only_t1 = stage_file(&mut store_a, b"file-only-t1");
    let b_shared = stage_file(&mut store_a, b"file-shared");
    let b_only_t2 = stage_file(&mut store_a, b"file-only-t2");
    assert_eq!(stage_file(&mut store_b, b"file-only-t1"), b_only_t1);
    assert_eq!(stage_file(&mut store_b, b"file-shared"), b_shared);
    assert_eq!(stage_file(&mut store_b, b"file-only-t2"), b_only_t2);

    let log = MemLog::new();
    let app_live = Arc::new(ScopeEraseApp::new(mode, rule, make_ring()));
    let cfg = EngineConfig {
        partition: PART,
        partition_rule: rule,
        ..EngineConfig::default()
    };
    let mut e: Engine<ScopeEraseApp, u64, ()> =
        Engine::open(Arc::clone(&app_live), (), Box::new(log.clone()), None, cfg).unwrap();
    e.set_time(Timestamp(1_000));
    e.command(
        1,
        &Caller::key(b"t1:doc"),
        None,
        ScopeCmd::Write {
            value: 1,
            blobs: vec![b_only_t1, b_shared],
            timer: None,
        },
    );
    e.command(
        2,
        &Caller::key(b"t2:doc"),
        None,
        ScopeCmd::Write {
            value: 2,
            blobs: vec![b_shared, b_only_t2],
            timer: None,
        },
    );
    let _ = settle(&mut e);

    // Pin pre-erasure records on store_a, then reopen from disk and verify.
    let shared_a: SharedBlobStore = Arc::new(Mutex::new(store_a.share().unwrap()));
    let mut pf_a = BlobPinFollower::new(
        Arc::clone(&app_live),
        PART,
        Arc::clone(&shared_a),
        log.reopen().reader().unwrap(),
        Arc::new(BlobPins::new(PART + 1)),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    while pf_a.step().unwrap() {}
    assert_eq!(pf_a.pinned_to(), Lsn(2));
    assert!(verify_blobs(std_a.as_ref(), false).unwrap().is_clean());

    // Now commit erasure of `t1` at LSN 3.
    e.command(
        3,
        &Caller::key(b"t1:erase"),
        None,
        ScopeCmd::Erase {
            placement_key: b"t1".to_vec(),
        },
    );
    let _ = settle(&mut e);

    // Reopen store_a from disk to confirm persisted pins-*.bin loads cleanly,
    // then advance past LSN 3.
    drop(pf_a);
    drop(shared_a);
    drop(store_a);
    let store_a_reopened = FileBlobStore::open(std_a.clone(), BlobConfig::default()).unwrap();
    let shared_a2: SharedBlobStore = Arc::new(Mutex::new(store_a_reopened.share().unwrap()));
    let mut pf_a2 = BlobPinFollower::new(
        Arc::clone(&app_live),
        PART,
        Arc::clone(&shared_a2),
        log.reopen().reader().unwrap(),
        Arc::new(BlobPins::new(PART + 1)),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    while pf_a2.step().unwrap() {}
    assert_eq!(pf_a2.pinned_to(), Lsn(3));
    // The released blob goes at the next sweep past the time it is held
    // until, and stays released across a reopen.
    assert!(store_a_reopened.contains(&b_only_t1).unwrap());
    assert!(verify_blobs(std_a.as_ref(), false).unwrap().is_clean());
    drop(pf_a2);
    drop(shared_a2);
    drop(store_a_reopened);
    let mut store_a_reopened = FileBlobStore::open(std_a.clone(), BlobConfig::default()).unwrap();
    store_a_reopened.sweep(Timestamp(u64::MAX), 16).unwrap();
    assert!(!store_a_reopened.contains(&b_only_t1).unwrap());
    assert!(store_a_reopened.contains(&b_shared).unwrap());
    assert!(store_a_reopened.contains(&b_only_t2).unwrap());
    assert!(verify_blobs(std_a.as_ref(), false).unwrap().is_clean());

    // Replay on store_b from LSN 0 WITHOUT SCOPE_KEY_T1 and verify byte-identical
    // pin_entries_snapshot.
    let mut destroyed = make_ring();
    destroyed
        .tombstone(
            SCOPE_KEY_T1,
            Position {
                partition: PART,
                lsn: Lsn(3),
            },
        )
        .unwrap();
    let app_no_key = Arc::new(app_live.with_keys(destroyed));
    let shared_b: SharedBlobStore = Arc::new(Mutex::new(store_b.share().unwrap()));
    let mut pf_b = BlobPinFollower::new(
        Arc::clone(&app_no_key),
        PART,
        Arc::clone(&shared_b),
        log.reopen().reader().unwrap(),
        Arc::new(BlobPins::new(PART + 1)),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    while pf_b.step().unwrap() {}
    assert_eq!(pf_b.pinned_to(), Lsn(3));
    assert_eq!(
        store_a_reopened.pin_entries_snapshot(PART).unwrap(),
        store_b.pin_entries_snapshot(PART).unwrap()
    );
    // Sweeping store_b past staging expiry removes the unpinned t1-only blob
    // while preserving the shared and t2-only blobs.
    assert_eq!(store_b.sweep(Timestamp(200_000), 16).unwrap(), 1);
    assert!(!store_b.contains(&b_only_t1).unwrap());
    assert!(store_b.contains(&b_shared).unwrap());
    assert!(store_b.contains(&b_only_t2).unwrap());
    assert!(verify_blobs(std_b.as_ref(), false).unwrap().is_clean());
}

#[test]
fn a_fact_committed_after_an_erasure_keeps_the_blob_it_names() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let mode = SealMode::AllScope {
        deployment_key: DEPLOY_KEY,
    };
    let dir = TempDir::new("file-blobs-after-q");
    let std = StdDir::open(dir.path(), StdOptions::default()).unwrap();
    let mut store = FileBlobStore::open(std.clone(), BlobConfig::default()).unwrap();
    let upload = |s: &mut FileBlobStore, expires: u64| -> BlobRef {
        let id = s.begin().unwrap();
        s.write(id, b"content both tenants name").unwrap();
        s.finish_staged(id, Timestamp(expires)).unwrap()
    };
    let blob = upload(&mut store, 100_000);

    let log = MemLog::new();
    let app = Arc::new(ScopeEraseApp::new(mode, rule, make_ring()));
    let cfg = EngineConfig {
        partition: PART,
        partition_rule: rule,
        ..EngineConfig::default()
    };
    let mut e: Engine<ScopeEraseApp, u64, ()> =
        Engine::open(Arc::clone(&app), (), Box::new(log.clone()), None, cfg).unwrap();
    e.set_time(Timestamp(1_000));
    e.command(
        1,
        &Caller::key(b"t1:doc"),
        None,
        ScopeCmd::Write {
            value: 1,
            blobs: vec![blob],
            timer: None,
        },
    );
    let _ = settle(&mut e);

    let shared: SharedBlobStore = Arc::new(Mutex::new(store.share().unwrap()));
    let pins = Arc::new(BlobPins::new(PART + 1));
    let mut pf = BlobPinFollower::new(
        Arc::clone(&app),
        PART,
        Arc::clone(&shared),
        log.reopen().reader().unwrap(),
        Arc::clone(&pins),
        log.reopen().first(),
    )
    .unwrap()
    .with_partition_rule(rule);
    while pf.step().unwrap() {}
    assert_eq!(pf.pinned_to(), Lsn(1));

    // A client of t2 uploads the same content and is answered; then t1 is
    // erased, and t2's command naming the blob is committed after the erasure.
    assert_eq!(upload(&mut store, 200_000), blob);
    e.command(
        2,
        &Caller::key(b"t1:erase"),
        None,
        ScopeCmd::Erase {
            placement_key: b"t1".to_vec(),
        },
    );
    let _ = settle(&mut e);
    while pf.step().unwrap() {}
    assert_eq!(pf.pinned_to(), Lsn(2));
    e.command(
        3,
        &Caller::key(b"t2:doc"),
        None,
        ScopeCmd::Write {
            value: 2,
            blobs: vec![blob],
            timer: None,
        },
    );
    let _ = settle(&mut e);
    while pf.step().unwrap() {}
    assert_eq!(pf.pinned_to(), Lsn(3));

    assert_eq!(pins.missing(), 0, "{:?}", pins.recent_missing());
    assert!(store.contains(&blob).unwrap());
    store.sweep(Timestamp(u64::MAX), 16).unwrap();
    assert!(store.contains(&blob).unwrap());
    assert!(verify_blobs(std.as_ref(), false).unwrap().is_clean());
}

#[test]
fn bogus_erased_without_app_erases_at_q_stops_replica_with_named_error() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let mode = SealMode::AllScope {
        deployment_key: DEPLOY_KEY,
    };
    let log = MemLog::new();
    let app_live = Arc::new(ScopeEraseApp::new(mode, rule, make_ring()));
    let cfg = EngineConfig {
        partition: PART,
        partition_rule: rule,
        ..EngineConfig::default()
    };
    let mut e: Engine<ScopeEraseApp, u64, ()> =
        Engine::open(Arc::clone(&app_live), (), Box::new(log.clone()), None, cfg).unwrap();
    e.set_time(Timestamp(1_000));

    // LSN 1: write for t1:acct.
    e.command(
        1,
        &Caller::key(b"t1:acct"),
        None,
        ScopeCmd::Write {
            value: 42,
            blobs: Vec::new(),
            timer: None,
        },
    );
    // LSN 2: ordinary write for t2:acct (NO App::erases!).
    e.command(
        2,
        &Caller::key(b"t2:acct"),
        None,
        ScopeCmd::Write {
            value: 99,
            blobs: Vec::new(),
            timer: None,
        },
    );
    // LSN 3: erases `t2`, NOT `t1`.
    e.command(
        3,
        &Caller::key(b"t2:erase"),
        None,
        ScopeCmd::Erase {
            placement_key: b"t2".to_vec(),
        },
    );
    let _ = settle(&mut e);

    let mut records = Vec::new();
    let _ = log
        .reopen()
        .reader()
        .unwrap()
        .read(Lsn(1), 16, &mut |lsn, payload| {
            records.push((lsn, payload.to_vec()));
            Ok(())
        })
        .unwrap();

    // Case A: tombstone claims erasure at LSN 2, which is an ordinary non-erasing record.
    let mut ring_a = make_ring();
    ring_a
        .tombstone(
            SCOPE_KEY_T1,
            Position {
                partition: PART,
                lsn: Lsn(2),
            },
        )
        .unwrap();
    let app_a = Arc::new(app_live.with_keys(ring_a));
    let mut core_a = Core::new(Arc::clone(&app_a), PART, 16, 1 << 20).with_partition_rule(rule);
    core_a.apply_record(records[0].0, &records[0].1).unwrap();
    let err_a = core_a
        .apply_record(records[1].0, &records[1].1)
        .expect_err("missing App::erases at q must stop replica");
    assert!(
        matches!(err_a, EngineError::Record { lsn: Lsn(2), .. }),
        "expected EngineError::Record at Lsn(2), got {err_a:?}"
    );

    // Case B: tombstone claims erasure at LSN 3, which erases `t2` instead of `t1`.
    let mut ring_b = make_ring();
    ring_b
        .tombstone(
            SCOPE_KEY_T1,
            Position {
                partition: PART,
                lsn: Lsn(3),
            },
        )
        .unwrap();
    let app_b = Arc::new(app_live.with_keys(ring_b));
    let mut core_b = Core::new(Arc::clone(&app_b), PART, 16, 1 << 20).with_partition_rule(rule);
    core_b.apply_record(records[0].0, &records[0].1).unwrap();
    core_b.apply_record(records[1].0, &records[1].1).unwrap();
    let err_b = core_b
        .apply_record(records[2].0, &records[2].1)
        .expect_err("wrong placement key at q must stop replica");
    assert!(
        matches!(err_b, EngineError::Record { lsn: Lsn(3), .. }),
        "expected EngineError::Record at Lsn(3), got {err_b:?}"
    );

    // Case C: cross-partition q stops replay immediately at p.
    let mut app_cross = app_live.with_keys(make_ring());
    app_cross.force_erased = Some((
        Lsn(1),
        Position {
            partition: PART + 1,
            lsn: Lsn(9),
        },
    ));
    let mut core_c = Core::new(Arc::new(app_cross), PART, 16, 1 << 20).with_partition_rule(rule);
    let err_c = core_c
        .apply_record(records[0].0, &records[0].1)
        .expect_err("cross-partition erasure must fail immediately");
    assert!(
        matches!(err_c, EngineError::Record { lsn: Lsn(1), .. }),
        "expected EngineError::Record at Lsn(1), got {err_c:?}"
    );

    // Case D: Replica with pending_erasures.bin persisted at checkpoint between p and q
    // still catches missing erasure at q after restart/rebuild.
    let pending_dir = TempDir::new("replica-pending-restart");
    let pending_zr: Arc<dyn Dir> = StdDir::open(pending_dir.path(), StdOptions::default()).unwrap();
    let snaps = MemSnapshotStore::new();
    let core_r1 = Core::new(Arc::clone(&app_a), PART, 16, 1 << 20).with_partition_rule(rule);
    // Log containing only LSN 1 so checkpoint saves at LSN 1 with (t1, q=2) pending!
    let log_part1 = MemLog::new();
    let mut writer = log_part1.reopen();
    let mut batch1 = Records::new();
    batch1.push(&records[0].1);
    writer.begin_append(&batch1).unwrap();
    assert_eq!(writer.poll_append().unwrap().unwrap(), Lsn(1));
    let mut r1 = Replica::new(
        core_r1,
        log_part1.reopen().reader().unwrap(),
        Box::new(snaps.clone()),
        1,
    )
    .with_pending_dir(Arc::clone(&pending_zr), 1 << 20);
    while r1.step().unwrap() {}
    assert_eq!(r1.newest(), Lsn(1));
    assert_eq!(
        validate_pending_erasures_file(&*pending_zr, PENDING_ERASURES_FILE, Lsn(1)).unwrap(),
        1
    );

    // Now append LSN 2 (non-erasing) and rebuild a fresh Replica from checkpoint + pending_erasures.bin.
    let mut batch2 = Records::new();
    batch2.push(&records[1].1);
    writer.begin_append(&batch2).unwrap();
    assert_eq!(writer.poll_append().unwrap().unwrap(), Lsn(2));
    let core_r2 = Core::new(Arc::clone(&app_a), PART, 16, 1 << 20).with_partition_rule(rule);
    let mut r2 = Replica::new(
        core_r2,
        log_part1.reopen().reader().unwrap(),
        Box::new(snaps),
        1,
    )
    .with_pending_dir(Arc::clone(&pending_zr), 1 << 20);
    r2.rebuild().unwrap();
    assert_eq!(r2.core().applied(), Lsn(1));
    let err_r2 = r2
        .step()
        .expect_err("rebuilt replica must enforce pending_erasures.bin at q");
    assert!(
        matches!(err_r2, EngineError::Record { lsn: Lsn(2), .. }),
        "expected EngineError::Record at Lsn(2), got {err_r2:?}"
    );
}

#[test]
fn unbounded_pending_erasures_handles_one_million_entries_in_bounded_ram_and_fails_closed() {
    let dir = TempDir::new("million-pending");
    let dir_zr: Arc<dyn Dir> = StdDir::open(dir.path(), StdOptions::default()).unwrap();
    let spill_threshold = 4 << 20; // 4 MiB RAM budget forces multiple disk spills.
    let mut pending = PendingErasures::with_spill_dir(Arc::clone(&dir_zr), spill_threshold);

    // Insert 1,000,000 distinct pending erasures (2 keys per LSN across 500,000 LSNs).
    const TOTAL: u64 = 1_000_000;
    for i in 0..TOTAL {
        let erased_at = Lsn(11 + (i / 2));
        let key = i.to_be_bytes();
        pending.insert(erased_at, &key).unwrap();
    }
    assert!(
        pending.spill_count() >= 2,
        "expected multiple spill runs within 4 MiB threshold, got {}",
        pending.spill_count()
    );
    assert!(
        pending.mem_bytes() <= spill_threshold,
        "in-memory bytes {} exceeded spill threshold {spill_threshold}",
        pending.mem_bytes()
    );

    // Write atomic sorted companion file `pending_erasures.bin` at checkpoint LSN 10.
    let written = pending.write_companion(&*dir_zr, Lsn(10)).unwrap();
    assert_eq!(written, TOTAL);
    assert_eq!(
        validate_pending_erasures_file(&*dir_zr, PENDING_ERASURES_FILE, Lsn(10)).unwrap(),
        TOTAL
    );

    // Plant a leftover crash `.tmp` file and confirm open_companion cleans it up
    // and streams the 1,000,000 entries cleanly without loading all of them into RAM.
    let tmp_path = dir.path().join("pending_erasures.bin.tmp");
    fs::write(&tmp_path, b"partial-crash-write").unwrap();

    let mut reopened =
        PendingErasures::open_companion(Arc::clone(&dir_zr), Lsn(10), spill_threshold).unwrap();
    assert!(!tmp_path.exists());
    assert_eq!(reopened.next_due(), Some(Lsn(11)));
    assert_eq!(reopened.mem_bytes(), 0);

    // Consume the first five LSNs (11..=15), two keys each.
    for offset in 0..5u64 {
        let lsn = Lsn(11 + offset);
        let k0 = (offset * 2).to_be_bytes();
        let k1 = (offset * 2 + 1).to_be_bytes();
        let expected: [&[u8]; 2] = [&k0, &k1];
        reopened.verify_and_consume(PART, lsn, &expected).unwrap();
    }
    assert_eq!(reopened.next_due(), Some(Lsn(16)));

    // Missing one of the two expected keys at LSN 16 fails closed.
    let only_one = (5u64 * 2).to_be_bytes();
    assert!(
        reopened
            .verify_and_consume(PART, Lsn(16), &[&only_one])
            .is_err()
    );

    // Fail-closed validation checks on a smaller valid companion file.
    let corrupt_dir = TempDir::new("corrupt-pending");
    let corrupt_zr: Arc<dyn Dir> = StdDir::open(corrupt_dir.path(), StdOptions::default()).unwrap();
    let mut small = PendingErasures::new();
    small.insert(Lsn(20), b"alpha").unwrap();
    small.insert(Lsn(25), b"beta").unwrap();
    assert_eq!(small.write_companion(&*corrupt_zr, Lsn(10)).unwrap(), 2);
    let p = corrupt_dir.path().join(PENDING_ERASURES_FILE);
    let orig = fs::read(&p).unwrap();

    // Wrong checkpoint LSN rejected.
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(11)).is_err());

    // Truncation rejected.
    fs::write(&p, &orig[..orig.len() - 1]).unwrap();
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(10)).is_err());

    // Trailing byte rejected.
    let mut extra = orig.clone();
    extra.push(0x00);
    fs::write(&p, &extra).unwrap();
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(10)).is_err());

    // Corrupted header byte rejected.
    let mut bad_hdr = orig.clone();
    bad_hdr[12] ^= 0x01;
    fs::write(&p, &bad_hdr).unwrap();
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(10)).is_err());

    // Corrupted entry byte rejected.
    let mut bad_entry = orig.clone();
    bad_entry[30] ^= 0x80;
    fs::write(&p, &bad_entry).unwrap();
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(10)).is_err());

    // Corrupted trailer byte rejected.
    let mut bad_trl = orig.clone();
    let last = bad_trl.len() - 1;
    bad_trl[last] ^= 0xFF;
    fs::write(&p, &bad_trl).unwrap();
    assert!(validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(10)).is_err());

    // Empty pending file (48 bytes) is valid.
    let mut empty = PendingErasures::new();
    assert_eq!(empty.write_companion(&*corrupt_zr, Lsn(40)).unwrap(), 0);
    assert_eq!(fs::metadata(&p).unwrap().len(), 48);
    assert_eq!(
        validate_pending_erasures_file(&*corrupt_zr, PENDING_ERASURES_FILE, Lsn(40)).unwrap(),
        0
    );
}
