//! Runtime integration bridging [`ObserverCatchUpDriver`] committed WAL deltas,
//! durable per-origin cursor persistence, authenticated peer framing, and
//! deterministic Last-Write-Wins (`LWW`) state application onto
//! [`zr_cluster::delta_sync::DeltaSyncSession`].

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use zr_base::{HlcClock, HlcTimestamp, KeyScopeId, NamespaceId, NodeId, crc32c};
use zr_cluster::delta_sync::{DeltaSyncConfig, DeltaSyncMsg, DeltaSyncOutput, DeltaSyncSession};
use zr_core::{LogError, Lsn};
use zr_engine::{BoundedObserverTap, CommittedDelta, ObserverEvent, WalObserver};
use zr_io::Dir;
use zr_wal::{CausalEnvelope, DELTA_WIRE_VER_CURRENT, DeltaCursor, DeltaRecord};

use crate::observer::{ObserverCatchUpDriver, ObserverConfig, ObserverStepOutcome};

/// Magic header for durable [`DeltaSyncBridge`] cursor state (`delta_cursors.bin`).
const DELTA_CURSORS_MAGIC: [u8; 8] = *b"ZRDSC001";
const DELTA_CURSORS_FILE: &str = "delta_cursors.bin";
const DELTA_CURSORS_TMP: &str = "delta_cursors.tmp";

/// Canonical Last-Write-Wins tie-breaker rank `(hlc_ts, origin_seq, origin_node, tombstone)`.
type LwwRank = (HlcTimestamp, u64, NodeId, bool);

/// Custom parser translating a [`CommittedDelta`] into `(key_scope, key, value, tombstone)`.
type DeltaFactParser =
    Box<dyn Fn(&CommittedDelta) -> Option<(KeyScopeId, Vec<u8>, Vec<u8>, bool)> + Send>;

#[derive(Default)]
struct CollectorObserver {
    queue: Mutex<VecDeque<CommittedDelta>>,
}

impl CollectorObserver {
    fn drain(&self) -> Vec<CommittedDelta> {
        let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        guard.drain(..).collect()
    }
}

impl WalObserver for CollectorObserver {
    fn on_event(&self, event: ObserverEvent) {
        if let ObserverEvent::Delta(delta) = event {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            guard.push_back(delta);
        }
    }
}

/// Default parser decoding committed WAL delta payloads into `(key_scope, key, value, tombstone)`.
///
/// Recognizes optional explicit prefix tags (`b"DEL\0"` tombstones, `b"PUT\0"`
/// writes, and optional `b"KS:"` 16-byte [`KeyScopeId`] headers) and otherwise
/// treats the committed routing key and fact/record payload as a live write in
/// `KeyScopeId::DEFAULT` (or `KeyScopeId::new(1)` when `scope_filter` names a
/// specific key scope).
fn default_parse_committed_delta(
    delta: &CommittedDelta,
    default_scope: KeyScopeId,
) -> Option<(KeyScopeId, Vec<u8>, Vec<u8>, bool)> {
    if delta.key.is_empty() && delta.facts.is_empty() && delta.payload.is_empty() {
        return None;
    }
    let raw: &[u8] = delta
        .facts
        .last()
        .map_or(delta.payload.as_ref(), |f| f.as_ref());
    let (scope, body) = if raw.len() >= 19 && &raw[..3] == b"KS:" {
        let ks = KeyScopeId::from_slice(&raw[3..19]).unwrap_or(default_scope);
        (ks, &raw[19..])
    } else {
        (default_scope, raw)
    };
    if let Some(rest) = body.strip_prefix(b"DEL\0") {
        let key = if rest.is_empty() {
            delta.key.to_vec()
        } else {
            rest.to_vec()
        };
        return Some((scope, key, Vec::new(), true));
    }
    if let Some(val) = body.strip_prefix(b"PUT\0") {
        return Some((scope, delta.key.to_vec(), val.to_vec(), false));
    }
    Some((scope, delta.key.to_vec(), body.to_vec(), false))
}

type LwwKey = (NamespaceId, KeyScopeId, Vec<u8>);
type LwwValue = (LwwRank, Option<Vec<u8>>);

/// Runtime bridge connecting a node's [`WalObserver`] commit stream
/// ([`ObserverCatchUpDriver`]) to a [`DeltaSyncSession`], durable cursor
/// storage (`delta_cursors.bin`), authenticated `ZRDS` peer framing, and a
/// deterministic Last-Write-Wins (`LWW`) state map.
pub struct DeltaSyncBridge {
    session: DeltaSyncSession,
    driver: Option<ObserverCatchUpDriver>,
    collector: Arc<CollectorObserver>,
    cursor_dir: Option<Arc<dyn Dir>>,
    default_key_scope: KeyScopeId,
    next_fallback_seq: u64,
    parser: Option<DeltaFactParser>,
    lww_entries: BTreeMap<LwwKey, LwwValue>,
}

impl std::fmt::Debug for DeltaSyncBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeltaSyncBridge")
            .field("local_node", &self.session.config().local_node)
            .field("has_driver", &self.driver.is_some())
            .field("has_cursor_dir", &self.cursor_dir.is_some())
            .field("lww_keys", &self.lww_entries.len())
            .finish()
    }
}

impl DeltaSyncBridge {
    /// Opens a [`DeltaSyncBridge`] wired to a [`Runtime`](crate::Runtime) or
    /// [`Handle`](crate::Handle)'s [`BoundedObserverTap`], restoring any
    /// persisted `local_origin_seq` and per-origin [`DeltaCursor`] high-water
    /// marks from `cursor_dir`.
    pub fn open_for_handle<A: zr_core::App>(
        handle: &crate::Handle<A>,
        tap: Arc<BoundedObserverTap>,
        observer_cfg: ObserverConfig,
        sync_cfg: DeltaSyncConfig,
        hlc: Option<HlcClock>,
        cursor_dir: Option<Arc<dyn Dir>>,
        now_us: u64,
    ) -> Result<Self, LogError> {
        let collector = Arc::new(CollectorObserver::default());
        let downstream: Arc<dyn WalObserver> = Arc::clone(&collector) as _;
        let driver = handle.observer_driver(tap, downstream, observer_cfg)?;
        Self::open_with_driver(sync_cfg, hlc, Some((driver, collector)), cursor_dir, now_us)
            .map_err(LogError::Io)
    }

    /// Opens a [`DeltaSyncBridge`] with an optional pre-built
    /// [`ObserverCatchUpDriver`], restoring any durable cursor state from
    /// `cursor_dir`.
    pub fn open(
        sync_cfg: DeltaSyncConfig,
        hlc: Option<HlcClock>,
        cursor_dir: Option<Arc<dyn Dir>>,
        now_us: u64,
    ) -> io::Result<Self> {
        Self::open_with_driver(sync_cfg, hlc, None, cursor_dir, now_us)
    }

    fn open_with_driver(
        sync_cfg: DeltaSyncConfig,
        hlc: Option<HlcClock>,
        driver_pair: Option<(ObserverCatchUpDriver, Arc<CollectorObserver>)>,
        cursor_dir: Option<Arc<dyn Dir>>,
        now_us: u64,
    ) -> io::Result<Self> {
        let default_key_scope = sync_cfg
            .scope_filter
            .key_scope
            .unwrap_or(KeyScopeId::DEFAULT);
        let mut session = match hlc {
            Some(clock) => DeltaSyncSession::with_clock(sync_cfg, clock),
            None => DeltaSyncSession::new(sync_cfg),
        };
        let mut next_fallback_seq = 1u64;
        if let Some(ref dir) = cursor_dir
            && let Some((saved_seq, cursors, saved_lww)) = load_durable_cursors(&**dir)?
        {
            if saved_seq > 0 {
                session.restore_local_origin_seq(saved_seq);
                next_fallback_seq = saved_seq.saturating_add(1);
            }
            if !cursors.is_empty() {
                session.restore_durable_cursors(cursors, now_us);
            }
            let (driver, collector) = match driver_pair {
                Some((d, c)) => (Some(d), c),
                None => (None, Arc::new(CollectorObserver::default())),
            };
            return Ok(Self {
                session,
                driver,
                collector,
                cursor_dir,
                default_key_scope,
                next_fallback_seq,
                parser: None,
                lww_entries: saved_lww,
            });
        }
        let (driver, collector) = match driver_pair {
            Some((d, c)) => (Some(d), c),
            None => (None, Arc::new(CollectorObserver::default())),
        };
        Ok(Self {
            session,
            driver,
            collector,
            cursor_dir,
            default_key_scope,
            next_fallback_seq,
            parser: None,
            lww_entries: BTreeMap::new(),
        })
    }

    /// Installs a custom fact parser translating each [`CommittedDelta`] into
    /// `(KeyScopeId, key, value, is_tombstone)`.
    pub fn with_fact_parser<F>(mut self, parser: F) -> Self
    where
        F: Fn(&CommittedDelta) -> Option<(KeyScopeId, Vec<u8>, Vec<u8>, bool)> + Send + 'static,
    {
        self.parser = Some(Box::new(parser));
        self
    }

    /// Borrows the underlying [`DeltaSyncSession`].
    pub fn session(&self) -> &DeltaSyncSession {
        &self.session
    }

    /// Mutably borrows the underlying [`DeltaSyncSession`].
    pub fn session_mut(&mut self) -> &mut DeltaSyncSession {
        &mut self.session
    }

    /// Drains up to `max_steps` committed records from the attached
    /// [`ObserverCatchUpDriver`] (including seamless WAL catch-up after ring
    /// overflow), feeds matching records into [`DeltaSyncSession::append_local_record`],
    /// applies them to the local LWW state, and persists updated cursors.
    pub fn ingest_committed_deltas(&mut self, max_steps: usize, now_us: u64) -> io::Result<usize> {
        if let Some(driver) = self.driver.as_mut() {
            for _ in 0..max_steps.max(1) {
                match driver.step() {
                    Ok(ObserverStepOutcome::Idle) => break,
                    Ok(_) => {}
                    Err(err) => {
                        return Err(io::Error::other(format!(
                            "observer catch-up driver failed: {err}"
                        )));
                    }
                }
            }
        }
        let drained = self.collector.drain();
        if drained.is_empty() {
            return Ok(0);
        }
        let mut ingested = 0usize;
        for delta in &drained {
            if self.ingest_one_delta(delta, now_us) {
                ingested += 1;
            }
        }
        if ingested > 0 {
            self.persist_cursors()?;
        }
        Ok(ingested)
    }

    /// Feeds a single [`CommittedDelta`] directly into the local LWW store and
    /// [`DeltaSyncSession`], persisting cursors when accepted.
    pub fn ingest_delta(&mut self, delta: &CommittedDelta, now_us: u64) -> io::Result<bool> {
        let accepted = self.ingest_one_delta(delta, now_us);
        if accepted {
            self.persist_cursors()?;
        }
        Ok(accepted)
    }

    fn ingest_one_delta(&mut self, delta: &CommittedDelta, now_us: u64) -> bool {
        let parsed = match self.parser.as_ref() {
            Some(p) => p(delta),
            None => default_parse_committed_delta(delta, self.default_key_scope),
        };
        let Some((key_scope, key, payload, tombstone)) = parsed else {
            return false;
        };
        let local_node = self.session.config().local_node;
        let envelope = match delta.envelope {
            Some(mut env) => {
                if env.origin_node != local_node {
                    env.origin_node = local_node;
                }
                if env.origin_seq >= self.next_fallback_seq {
                    self.next_fallback_seq = env.origin_seq.saturating_add(1);
                }
                env
            }
            None => {
                let seq = self.next_fallback_seq;
                self.next_fallback_seq = self.next_fallback_seq.saturating_add(1);
                let hlc_ts = if delta.hlc_ts == HlcTimestamp::ZERO {
                    self.session.hlc_clock_mut().tick(now_us)
                } else {
                    let _ = self.session.hlc_clock_mut().observe(now_us, delta.hlc_ts);
                    delta.hlc_ts
                };
                let mut idem = [0u8; 32];
                idem[..16].copy_from_slice(&local_node.to_be_bytes());
                idem[16..20].copy_from_slice(&delta.partition.to_be_bytes());
                idem[24..32].copy_from_slice(&delta.cursor.to_be_bytes());
                CausalEnvelope::new(
                    delta.namespace_id,
                    hlc_ts,
                    local_node,
                    seq,
                    idem,
                    (seq > 1).then_some(seq - 1),
                )
            }
        };
        let rec = DeltaRecord {
            envelope,
            key_scope,
            key,
            payload,
            tombstone,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        self.apply_lww(&rec);
        if rec.envelope.origin_seq > self.session.local_origin_seq() {
            self.session
                .restore_local_origin_seq(rec.envelope.origin_seq);
        }
        self.session.append_local_record(rec, now_us)
    }

    /// Initiates or re-initiates a delta sync handshake with `peer`, returning
    /// framed `ZRDS` wire messages `(to_peer, wire_bytes)`.
    pub fn connect_peer(
        &mut self,
        peer: NodeId,
        now_us: u64,
    ) -> io::Result<Vec<(NodeId, Vec<u8>)>> {
        let outputs = self.session.connect_peer(peer, now_us);
        self.process_outputs(outputs)
    }

    /// Notifies the session that the transport link to `peer` disconnected.
    pub fn on_disconnect(&mut self, peer: NodeId) {
        self.session.on_disconnect(peer);
    }

    /// Advances retransmission and handshake timers at `now_us`, returning any
    /// framed `ZRDS` wire messages to transmit.
    pub fn tick(&mut self, now_us: u64) -> io::Result<Vec<(NodeId, Vec<u8>)>> {
        let outputs = self.session.tick(now_us);
        self.process_outputs(outputs)
    }

    /// Processes one inbound `ZRDS` frame received over a transport link
    /// authenticated as `authenticated_peer`.
    ///
    /// Rejects frames whose embedded `sender()` disagrees with
    /// `authenticated_peer`, applies all committed remote deltas through
    /// deterministic LWW conflict resolution, persists updated cursors durably
    /// before emitting acknowledgements, and returns outbound `(to_peer, wire_bytes)`.
    pub fn receive_authenticated_frame(
        &mut self,
        authenticated_peer: NodeId,
        frame: &[u8],
        now_us: u64,
    ) -> io::Result<Vec<(NodeId, Vec<u8>)>> {
        let msg = DeltaSyncMsg::decode(frame).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed delta sync frame: {e}"),
            )
        })?;
        if msg.sender() != authenticated_peer {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "delta sync sender mismatch: frame claims {:?} on link authenticated as {:?}",
                    msg.sender(),
                    authenticated_peer
                ),
            ));
        }
        let outputs = self.session.on_message(msg, now_us);
        self.process_outputs(outputs)
    }

    fn process_outputs(
        &mut self,
        outputs: Vec<DeltaSyncOutput>,
    ) -> io::Result<Vec<(NodeId, Vec<u8>)>> {
        let mut outbound = Vec::new();
        let mut state_changed = false;
        for out in outputs {
            match out {
                DeltaSyncOutput::CommitDelta(rec) => {
                    self.apply_lww(&rec);
                    state_changed = true;
                }
                DeltaSyncOutput::Send { to, msg } => {
                    if matches!(msg, DeltaSyncMsg::Ack { .. }) {
                        state_changed = true;
                    }
                    let bytes = msg
                        .to_bytes()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    outbound.push((to, bytes));
                }
                DeltaSyncOutput::PeerNegotiated { .. } | DeltaSyncOutput::PeerRefused { .. } => {}
            }
        }
        if state_changed {
            self.persist_cursors()?;
        }
        Ok(outbound)
    }

    fn apply_lww(&mut self, rec: &DeltaRecord) {
        let rank: LwwRank = (
            rec.envelope.hlc_ts,
            rec.envelope.origin_seq,
            rec.envelope.origin_node,
            rec.tombstone,
        );
        let value = (!rec.tombstone).then(|| rec.payload.clone());
        let full_key = (rec.envelope.namespace_id, rec.key_scope, rec.key.clone());
        match self.lww_entries.get_mut(&full_key) {
            Some((existing_rank, existing_val)) => {
                if rank > *existing_rank {
                    *existing_rank = rank;
                    *existing_val = value;
                }
            }
            None => {
                self.lww_entries.insert(full_key, (rank, value));
            }
        }
    }

    /// Reads the converged Last-Write-Wins live value for
    /// `(namespace_id, key_scope, key)`, returning `None` when absent or
    /// deleted by a higher-ranked tombstone.
    pub fn get_lww(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: &[u8],
    ) -> Option<&[u8]> {
        self.lww_entries
            .get(&(namespace_id, key_scope, key.to_vec()))
            .and_then(|(_, v)| v.as_deref())
    }

    /// Returns a snapshot of all converged live `(key -> value)` entries within
    /// `(namespace_id, key_scope)`.
    pub fn live_keys_in(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut out = BTreeMap::new();
        for ((ns, ks, k), (_, val)) in &self.lww_entries {
            if *ns == namespace_id
                && *ks == key_scope
                && let Some(v) = val
            {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    }

    /// Persists `local_origin_seq`, all durable per-origin high-water cursors,
    /// and the converged LWW state atomically to `delta_cursors.bin` when
    /// `cursor_dir` is set.
    pub fn persist_cursors(&self) -> io::Result<()> {
        let Some(ref dir) = self.cursor_dir else {
            return Ok(());
        };
        let cursors = self.session.durable_cursors();
        let count = u32::try_from(cursors.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many delta cursors to encode",
            )
        })?;
        let lww_count = u32::try_from(self.lww_entries.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many LWW entries to encode",
            )
        })?;
        let local_seq = self
            .session
            .local_origin_seq()
            .max(self.next_fallback_seq.saturating_sub(1));
        let mut buf =
            Vec::with_capacity(8 + 8 + 4 + cursors.len() * DeltaCursor::ENCODED_LEN + 4 + 4);
        buf.extend_from_slice(&DELTA_CURSORS_MAGIC);
        buf.extend_from_slice(&local_seq.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        for cursor in cursors.values() {
            buf.extend_from_slice(&cursor.to_bytes());
        }
        buf.extend_from_slice(&lww_count.to_le_bytes());
        for ((ns, ks, key), ((hlc, seq, origin, tomb), val)) in &self.lww_entries {
            let key_len = u32::try_from(key.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "LWW key length overflow")
            })?;
            buf.extend_from_slice(&ns.to_be_bytes());
            buf.extend_from_slice(&ks.to_be_bytes());
            buf.extend_from_slice(&hlc.to_be_bytes());
            buf.extend_from_slice(&seq.to_le_bytes());
            buf.extend_from_slice(&origin.to_be_bytes());
            buf.push(u8::from(*tomb));
            buf.extend_from_slice(&key_len.to_le_bytes());
            buf.extend_from_slice(key);
            match val {
                None => {
                    buf.push(0);
                }
                Some(v) => {
                    let val_len = u32::try_from(v.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "LWW value length overflow")
                    })?;
                    buf.push(1);
                    buf.extend_from_slice(&val_len.to_le_bytes());
                    buf.extend_from_slice(v);
                }
            }
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());

        let _ = dir.remove(DELTA_CURSORS_TMP);
        let mut f = dir.create(DELTA_CURSORS_TMP)?;
        f.write_at(0, &buf)?;
        f.sync()?;
        drop(f);
        dir.rename(DELTA_CURSORS_TMP, DELTA_CURSORS_FILE)?;
        dir.sync()?;
        Ok(())
    }
}

type LoadedDeltaState = (
    u64,
    Vec<DeltaCursor>,
    BTreeMap<(NamespaceId, KeyScopeId, Vec<u8>), (LwwRank, Option<Vec<u8>>)>,
);

fn load_durable_cursors(dir: &dyn Dir) -> io::Result<Option<LoadedDeltaState>> {
    if !dir.exists(DELTA_CURSORS_FILE)? {
        return Ok(None);
    }
    let file = dir.open(DELTA_CURSORS_FILE)?;
    let len = usize::try_from(file.len()?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin length overflow",
        )
    })?;
    if len < 8 + 8 + 4 + 4 + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin truncated",
        ));
    }
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    while got < len {
        let n = file.read_at(got as u64, &mut buf[got..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading delta_cursors.bin",
            ));
        }
        got += n;
    }
    if buf[..8] != DELTA_CURSORS_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid delta_cursors.bin magic",
        ));
    }
    let stored_crc = u32::from_le_bytes(buf[len - 4..].try_into().unwrap());
    if crc32c(&buf[..len - 4]) != stored_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin CRC-32C mismatch",
        ));
    }
    let local_seq = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let count = u32::from_le_bytes(buf[16..20].try_into().unwrap()) as usize;
    let body = &buf[20..len - 4];
    let cursors_bytes = count.checked_mul(DeltaCursor::ENCODED_LEN).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin count overflow",
        )
    })?;
    if body.len() < cursors_bytes + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin cursor payload truncated",
        ));
    }
    let mut cursors = Vec::with_capacity(count);
    for idx in 0..count {
        let start = idx * DeltaCursor::ENCODED_LEN;
        let (cursor, _) =
            DeltaCursor::decode_prefix(&body[start..start + DeltaCursor::ENCODED_LEN])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        cursors.push(cursor);
    }
    let mut pos = cursors_bytes;
    let lww_count = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut lww = BTreeMap::new();
    for _ in 0..lww_count {
        // 16 (ns) + 16 (ks) + 20 (hlc) + 8 (seq) + 16 (origin) + 1 (tomb) + 4 (key_len) = 81
        if body.len().saturating_sub(pos) < 81 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "delta_cursors.bin LWW entry header truncated",
            ));
        }
        let ns = NamespaceId::from_slice(&body[pos..pos + 16]).unwrap();
        pos += 16;
        let ks = KeyScopeId::from_slice(&body[pos..pos + 16]).unwrap();
        pos += 16;
        let hlc = HlcTimestamp::from_slice(&body[pos..pos + 20]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HLC in delta_cursors.bin",
            )
        })?;
        pos += 20;
        let seq = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let origin = NodeId::from_slice(&body[pos..pos + 16]).unwrap();
        pos += 16;
        let tomb = body[pos] != 0;
        pos += 1;
        let key_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if body.len().saturating_sub(pos) < key_len + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "delta_cursors.bin LWW key truncated",
            ));
        }
        let key = body[pos..pos + key_len].to_vec();
        pos += key_len;
        let has_val = body[pos] != 0;
        pos += 1;
        let val = if has_val {
            if body.len().saturating_sub(pos) < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "delta_cursors.bin LWW value length truncated",
                ));
            }
            let val_len = u32::from_le_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if body.len().saturating_sub(pos) < val_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "delta_cursors.bin LWW value truncated",
                ));
            }
            let v = body[pos..pos + val_len].to_vec();
            pos += val_len;
            Some(v)
        } else {
            None
        };
        lww.insert((ns, ks, key), ((hlc, seq, origin, tomb), val));
    }
    if pos != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "delta_cursors.bin trailing bytes",
        ));
    }
    Ok(Some((local_seq, cursors, lww)))
}

#[allow(dead_code)]
const _ASSERT_LSN_USED: Lsn = Lsn::ZERO;
