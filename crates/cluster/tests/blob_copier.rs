//! Integration and deterministic simulation tests for [`BlobCopier`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use zero_rs_cluster::{
    BlobBody, BlobConfig, BlobCopier, BlobDone, BlobMembers, BlobMessage, BlobName, BlobOp,
    BlobOpId, BlobOutput, BlobRead, BlobStart, BlobStat, DecodeError, MAX_REPLICAS, MemberRole,
    Message, Role, Versions,
};
use zr_base::{Rng, crc32c};
use zr_core::{BlobRef, BlobWriteId, Nanos, RefusalCode};

// ---------------------------------------------------------------------------
// Pure-Rust SHA-256 (FIPS 180-4) for real digest verification in test stores
// ---------------------------------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = SHA256_INIT;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&k, &wi) in SHA256_K.iter().zip(&w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn make_blob(data: &[u8]) -> (BlobRef, [u8; 32]) {
    let digest = sha256(data);
    (
        BlobRef {
            hash: digest,
            len: data.len() as u64,
        },
        digest,
    )
}

fn pattern_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf);
    buf
}

fn expiry_covers(held: u64, required: u64) -> bool {
    held == 0 || (required != 0 && held >= required)
}

fn merge_expiry(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

// ---------------------------------------------------------------------------
// Deterministic in-memory blob store with fault injection
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key([u8; 32], u64);

impl From<BlobRef> for Key {
    fn from(b: BlobRef) -> Self {
        Self(b.hash, b.len)
    }
}

impl From<Key> for BlobRef {
    fn from(k: Key) -> Self {
        Self {
            hash: k.0,
            len: k.1,
        }
    }
}

#[derive(Clone, Debug)]
struct StoredBlob {
    sha256: [u8; 32],
    expires: u64,
    data: Bytes,
}

#[derive(Default)]
struct SimBlobStore {
    durable: BTreeMap<Key, StoredBlob>,
    in_progress: BTreeMap<u64, Vec<u8>>,
    next_write: u64,
    peak_open_writes: usize,
    shared_scope: bool,
    max_staged: Option<usize>,
    fail_next: bool,
    /// When set, flips the first byte read from `read_raw` (simulating a
    /// lying/corrupt sender whose frame still carries a valid CRC-32C!).
    tamper_reads: bool,
    /// When set, reports a forged `sha256` on `read_raw`.
    forge_sha256: Option<[u8; 32]>,
    aborted_count: u64,
}

impl SimBlobStore {
    fn new_shared() -> Self {
        Self {
            shared_scope: true,
            ..Self::default()
        }
    }

    fn put(&mut self, data: &[u8], expires: u64) -> (BlobRef, [u8; 32]) {
        let (blob, digest) = make_blob(data);
        self.put_raw(blob, digest, Bytes::copy_from_slice(data), expires);
        (blob, digest)
    }

    fn put_raw(&mut self, blob: BlobRef, sha256: [u8; 32], data: Bytes, expires: u64) {
        let key = Key::from(blob);
        let eff = match self.durable.get(&key) {
            Some(old) => merge_expiry(old.expires, expires),
            None => expires,
        };
        self.durable.insert(
            key,
            StoredBlob {
                sha256,
                expires: eff,
                data,
            },
        );
    }

    fn staged_count(&self) -> usize {
        self.durable.values().filter(|b| b.expires != 0).count()
    }

    fn sweep(&mut self, before: u64) -> usize {
        let n_before = self.durable.len();
        self.durable
            .retain(|_, b| b.expires == 0 || b.expires >= before);
        n_before - self.durable.len()
    }

    fn crash(&mut self) {
        self.in_progress.clear();
    }

    fn wipe(&mut self) {
        self.durable.clear();
        self.in_progress.clear();
    }

    fn holds_covering(&self, blob: BlobRef, required_expires: u64) -> bool {
        self.durable
            .get(&Key::from(blob))
            .is_some_and(|b| expiry_covers(b.expires, required_expires))
    }

    fn get_bytes(&self, blob: BlobRef) -> Option<&[u8]> {
        self.durable.get(&Key::from(blob)).map(|b| &b.data[..])
    }

    fn exec(&mut self, op: BlobOp) -> BlobDone {
        if self.fail_next {
            self.fail_next = false;
            return BlobDone::Failed;
        }
        match op {
            BlobOp::Stat { blob } => {
                BlobDone::Stat(self.durable.get(&Key::from(blob)).map(|b| BlobStat {
                    sha256: b.sha256,
                    expires: b.expires,
                }))
            }
            BlobOp::ReadRaw { blob, offset, len } => {
                let Some(entry) = self.durable.get(&Key::from(blob)) else {
                    return BlobDone::ReadRaw(None);
                };
                let start = offset as usize;
                let end = start.saturating_add(len).min(entry.data.len());
                let mut data = entry.data.slice(start..end);
                if self.tamper_reads && !data.is_empty() {
                    let mut owned = data.to_vec();
                    owned[0] ^= 0x01;
                    data = Bytes::from(owned);
                }
                let reported_sha = self.forge_sha256.unwrap_or(entry.sha256);
                BlobDone::ReadRaw(Some(BlobRead {
                    stat: BlobStat {
                        sha256: reported_sha,
                        expires: entry.expires,
                    },
                    data,
                }))
            }
            BlobOp::Begin => {
                self.next_write += 1;
                let id = BlobWriteId(self.next_write);
                self.in_progress.insert(id.0, Vec::new());
                self.peak_open_writes = self.peak_open_writes.max(self.in_progress.len());
                BlobDone::Begun(id)
            }
            BlobOp::Write { id, data } => {
                let Some(buf) = self.in_progress.get_mut(&id.0) else {
                    return BlobDone::Failed;
                };
                buf.extend_from_slice(&data);
                BlobDone::Done
            }
            BlobOp::FinishCopy {
                id,
                blob,
                sha256: expected,
                expires,
            } => {
                let Some(buf) = self.in_progress.remove(&id.0) else {
                    return BlobDone::Failed;
                };
                if buf.len() as u64 != blob.len {
                    return BlobDone::Mismatch;
                }
                let actual = sha256(&buf);
                if actual != expected {
                    return BlobDone::Mismatch;
                }
                if self.shared_scope && blob.hash != actual {
                    return BlobDone::Mismatch;
                }
                let key = Key::from(blob);
                let already = self.durable.contains_key(&key);
                if !already
                    && expires != 0
                    && self
                        .max_staged
                        .is_some_and(|cap| self.staged_count() >= cap)
                {
                    return BlobDone::Full;
                }
                let eff = match self.durable.get(&key) {
                    Some(old) => merge_expiry(old.expires, expires),
                    None => expires,
                };
                self.durable.insert(
                    key,
                    StoredBlob {
                        sha256: actual,
                        expires: eff,
                        data: Bytes::from(buf),
                    },
                );
                BlobDone::Finished { expires: eff }
            }
            BlobOp::Restage {
                blob,
                expected_sha256,
                expires,
            } => {
                let key = Key::from(blob);
                let Some(entry) = self.durable.get_mut(&key) else {
                    return BlobDone::Stat(None);
                };
                if expected_sha256.is_some_and(|exp| exp != entry.sha256) {
                    return BlobDone::Mismatch;
                }
                entry.expires = merge_expiry(entry.expires, expires);
                BlobDone::Stat(Some(BlobStat {
                    sha256: entry.sha256,
                    expires: entry.expires,
                }))
            }
            BlobOp::Abort { id } => {
                self.in_progress.remove(&id.0);
                self.aborted_count += 1;
                BlobDone::Done
            }
            BlobOp::Names { after, max } => {
                let mut entries = Vec::new();
                let mut has_more = false;
                let after_key = after.map(Key::from);
                for (&k, v) in &self.durable {
                    if after_key.is_some_and(|a| k <= a) {
                        continue;
                    }
                    if entries.len() == max {
                        has_more = true;
                        break;
                    }
                    entries.push(BlobName {
                        blob: BlobRef::from(k),
                        expires: v.expires,
                    });
                }
                BlobDone::Names {
                    entries,
                    end: !has_more,
                }
            }
            _ => BlobDone::Failed,
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic simulated network harness over encoded wire frames
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Packet {
    deliver_at: Nanos,
    seq: u64,
    from: u16,
    to: u16,
    wire: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Held {
        node: u16,
        id: u64,
        blob: BlobRef,
        expires: u64,
    },
    TimedOut {
        node: u16,
        id: u64,
        blob: BlobRef,
        code: RefusalCode,
    },
    Fetched {
        node: u16,
        blob: BlobRef,
        expires: u64,
    },
    Absent {
        node: u16,
        blob: BlobRef,
    },
    LoadReady {
        node: u16,
        id: u64,
        blob: BlobRef,
        expires: u64,
    },
    LoadFailed {
        node: u16,
        id: u64,
        blob: BlobRef,
        code: RefusalCode,
    },
    Whole {
        node: u16,
    },
    ScopeMismatch {
        node: u16,
        peer: u16,
        scope: u64,
    },
    Stopped {
        node: u16,
    },
}

struct Node {
    copier: BlobCopier,
    store: SimBlobStore,
    pending_store: VecDeque<(BlobOpId, BlobOp)>,
    peak_active: usize,
    peak_in_flight_chunks: usize,
    peak_taking: usize,
    peak_serving: usize,
    peak_sync: usize,
}

impl Node {
    fn check_bounds(&mut self) {
        let cfg = self.copier.config();
        let active = self.copier.active_transfers();
        let chunks = self.copier.in_flight_chunks();
        let taking = self.copier.taking();
        let serving = self.copier.serving();
        let sync = self.copier.sync_pending();
        assert!(
            self.copier.open_offers() <= cfg.offers,
            "offers exceeded: {} > {}",
            self.copier.open_offers(),
            cfg.offers
        );
        assert!(
            self.copier.open_wants() <= cfg.wanted,
            "wanted exceeded: {} > {}",
            self.copier.open_wants(),
            cfg.wanted
        );
        assert!(
            self.copier.open_loads() <= cfg.loads,
            "loads exceeded: {} > {}",
            self.copier.open_loads(),
            cfg.loads
        );
        assert!(
            taking <= cfg.taking,
            "taking exceeded: {taking} > {}",
            cfg.taking
        );
        assert!(
            sync <= cfg.taking,
            "sync_pending exceeded: {sync} > {}",
            cfg.taking
        );
        assert!(
            serving <= cfg.serving,
            "serving exceeded: {serving} > {}",
            cfg.serving
        );
        assert!(
            active <= cfg.incoming,
            "active_transfers exceeded: {active} > {}",
            cfg.incoming
        );
        assert!(
            chunks <= cfg.incoming * cfg.window,
            "in_flight_chunks exceeded: {chunks} > {}",
            cfg.incoming * cfg.window
        );
        assert!(
            self.store.peak_open_writes <= cfg.incoming,
            "open store writes exceeded: {} > {}",
            self.store.peak_open_writes,
            cfg.incoming
        );
        self.peak_active = self.peak_active.max(active);
        self.peak_in_flight_chunks = self.peak_in_flight_chunks.max(chunks);
        self.peak_taking = self.peak_taking.max(taking);
        self.peak_serving = self.peak_serving.max(serving);
        self.peak_sync = self.peak_sync.max(sync);
    }
}

struct Faults {
    drop_pct: u64,
    dup_pct: u64,
    corrupt_chunk_pct: u64,
    min_delay: Nanos,
    max_delay: Nanos,
    async_store: bool,
    check_versions: bool,
}

impl Default for Faults {
    fn default() -> Self {
        Self {
            drop_pct: 0,
            dup_pct: 0,
            corrupt_chunk_pct: 0,
            min_delay: 1_000_000,
            max_delay: 1_000_000,
            async_store: false,
            check_versions: false,
        }
    }
}

struct SimCluster {
    partition: u32,
    now: Nanos,
    seq: u64,
    rng: Rng,
    nodes: BTreeMap<u16, Node>,
    cuts: BTreeSet<(u16, u16)>,
    in_flight: Vec<Packet>,
    events: Vec<Event>,
    faults: Faults,
    corrupt_next_chunks: usize,
    frames_sent: u64,
}

impl SimCluster {
    fn new_with_configs(
        partition: u32,
        members: &BlobMembers,
        configs: Vec<BlobConfig>,
        starts: BTreeMap<u16, BlobStart>,
        net_seed: u64,
    ) -> Self {
        let mut nodes = BTreeMap::new();
        for cfg in configs {
            let id = cfg.replica;
            let start = starts.get(&id).cloned().unwrap_or(BlobStart::Whole);
            let mut copier =
                BlobCopier::new(cfg, partition, members.clone(), start).expect("valid test copier");
            copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
            nodes.insert(
                id,
                Node {
                    copier,
                    store: SimBlobStore::new_shared(),
                    pending_store: VecDeque::new(),
                    peak_active: 0,
                    peak_in_flight_chunks: 0,
                    peak_taking: 0,
                    peak_serving: 0,
                    peak_sync: 0,
                },
            );
        }
        Self {
            partition,
            now: 0,
            seq: 0,
            rng: Rng::new(net_seed),
            nodes,
            cuts: BTreeSet::new(),
            in_flight: Vec::new(),
            events: Vec::new(),
            faults: Faults::default(),
            corrupt_next_chunks: 0,
            frames_sent: 0,
        }
    }

    fn new_three(chunk: usize, seed: u64) -> Self {
        let members = BlobMembers::group(3).unwrap();
        let configs = (0..3)
            .map(|r| {
                let mut c = BlobConfig::new(7, r, seed.wrapping_add(u64::from(r) * 101 + 1));
                c.chunk = chunk;
                c.retry = 50_000_000;
                c.pause = 200_000_000;
                c.offer_timeout = 1_000_000_000;
                c.load_timeout = 1_000_000_000;
                c
            })
            .collect();
        Self::new_with_configs(3, &members, configs, BTreeMap::new(), seed ^ 0x9e37_79b9)
    }

    fn cut_both_ways(&mut self, a: u16, b: u16) {
        self.cuts.insert((a, b));
        self.cuts.insert((b, a));
    }

    fn heal_both_ways(&mut self, a: u16, b: u16) {
        self.cuts.remove(&(a, b));
        self.cuts.remove(&(b, a));
    }

    fn isolate(&mut self, n: u16) {
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for other in ids {
            if other != n {
                self.cut_both_ways(n, other);
            }
        }
    }

    fn heal_all(&mut self) {
        self.cuts.clear();
    }

    fn node(&self, id: u16) -> &Node {
        self.nodes.get(&id).expect("node exists")
    }

    fn node_mut(&mut self, id: u16) -> &mut Node {
        self.nodes.get_mut(&id).expect("node exists")
    }

    fn handle_outputs(&mut self, node_id: u16, outputs: Vec<BlobOutput>) {
        let mut queue = VecDeque::from(outputs);
        while let Some(out) = queue.pop_front() {
            match out {
                BlobOutput::Send { to, message } => {
                    assert_eq!(message.from, node_id);
                    assert_eq!(message.partition, self.partition);
                    let max_frame = self.node(node_id).copier.config().max_frame;
                    let mut raw = Vec::new();
                    message.encode(&mut raw);
                    assert!(
                        raw.len() <= max_frame,
                        "frame exceeds max_frame: {} > {max_frame}",
                        raw.len()
                    );
                    assert!(BlobMessage::is_blob(&raw));
                    let wire = Bytes::from(raw);
                    let decoded = BlobMessage::decode(&wire).expect("emitted message must decode");
                    assert_eq!(decoded, message);
                    if self.faults.check_versions {
                        for v in Versions::KNOWN.lowest()..=Versions::KNOWN.highest() {
                            assert_eq!(
                                Message::decode_at(v, &wire),
                                Err(DecodeError::UnknownTag(wire[0]))
                            );
                        }
                    }
                    self.frames_sent += 1;
                    if self.cuts.contains(&(node_id, to)) {
                        continue;
                    }
                    if self.faults.drop_pct > 0 && self.rng.chance(self.faults.drop_pct, 100) {
                        continue;
                    }
                    let mut final_wire = wire.clone();
                    let is_nonempty_chunk =
                        matches!(&message.body, BlobBody::Chunk { chunk, .. } if !chunk.is_empty());
                    if is_nonempty_chunk
                        && (self.corrupt_next_chunks > 0
                            || (self.faults.corrupt_chunk_pct > 0
                                && self.rng.chance(self.faults.corrupt_chunk_pct, 100)))
                    {
                        if self.corrupt_next_chunks > 0 {
                            self.corrupt_next_chunks -= 1;
                        }
                        let mut mutated = wire.to_vec();
                        let last = mutated.len() - 1;
                        mutated[last] ^= 0x40;
                        final_wire = Bytes::from(mutated);
                    }
                    let delay = self.rng.range(self.faults.min_delay, self.faults.max_delay);
                    self.seq += 1;
                    self.in_flight.push(Packet {
                        deliver_at: self.now.saturating_add(delay),
                        seq: self.seq,
                        from: node_id,
                        to,
                        wire: final_wire,
                    });
                    if self.faults.dup_pct > 0 && self.rng.chance(self.faults.dup_pct, 100) {
                        let d2 = self.rng.range(self.faults.min_delay, self.faults.max_delay);
                        self.seq += 1;
                        self.in_flight.push(Packet {
                            deliver_at: self.now.saturating_add(d2),
                            seq: self.seq,
                            from: node_id,
                            to,
                            wire,
                        });
                    }
                }
                BlobOutput::Store { id, op } => {
                    if self.faults.async_store {
                        self.node_mut(node_id).pending_store.push_back((id, op));
                    } else {
                        let now = self.now;
                        let mut next = Vec::new();
                        let n = self.node_mut(node_id);
                        let done = n.store.exec(op);
                        n.copier.store_done(now, id, done, &mut next);
                        n.check_bounds();
                        for item in next {
                            queue.push_back(item);
                        }
                    }
                }
                BlobOutput::Held { id, blob, expires } => {
                    self.events.push(Event::Held {
                        node: node_id,
                        id,
                        blob,
                        expires,
                    });
                }
                BlobOutput::TimedOut { id, blob, refusal } => {
                    self.events.push(Event::TimedOut {
                        node: node_id,
                        id,
                        blob,
                        code: refusal.code,
                    });
                }
                BlobOutput::Fetched { blob, expires } => {
                    self.events.push(Event::Fetched {
                        node: node_id,
                        blob,
                        expires,
                    });
                }
                BlobOutput::Absent { blob } => {
                    self.events.push(Event::Absent {
                        node: node_id,
                        blob,
                    });
                }
                BlobOutput::LoadReady { id, blob, expires } => {
                    self.events.push(Event::LoadReady {
                        node: node_id,
                        id,
                        blob,
                        expires,
                    });
                }
                BlobOutput::LoadFailed { id, blob, refusal } => {
                    self.events.push(Event::LoadFailed {
                        node: node_id,
                        id,
                        blob,
                        code: refusal.code,
                    });
                }
                BlobOutput::Whole => {
                    self.events.push(Event::Whole { node: node_id });
                }
                BlobOutput::ScopeMismatch { peer, scope } => {
                    self.events.push(Event::ScopeMismatch {
                        node: node_id,
                        peer,
                        scope,
                    });
                }
                BlobOutput::EpochNotice { .. } | BlobOutput::WholeReported { .. } => {}
                BlobOutput::Stopped => {
                    self.events.push(Event::Stopped { node: node_id });
                }
            }
        }
        self.node_mut(node_id).check_bounds();
    }

    fn drain_one_store_op(&mut self, node_id: u16) -> bool {
        let Some((id, op)) = self.node_mut(node_id).pending_store.pop_front() else {
            return false;
        };
        let now = self.now;
        let mut out = Vec::new();
        let n = self.node_mut(node_id);
        let done = n.store.exec(op);
        n.copier.store_done(now, id, done, &mut out);
        n.check_bounds();
        self.handle_outputs(node_id, out);
        true
    }

    fn offer(
        &mut self,
        node_id: u16,
        offer_id: u64,
        data: &[u8],
        expires: u64,
    ) -> Result<(BlobRef, [u8; 32]), RefusalCode> {
        let (blob, sha) = self.node_mut(node_id).store.put(data, expires);
        let now = self.now;
        let mut out = Vec::new();
        self.node_mut(node_id)
            .copier
            .offer(now, offer_id, blob, sha, expires, &mut out)
            .map_err(|r| r.code)?;
        self.handle_outputs(node_id, out);
        Ok((blob, sha))
    }

    fn want(&mut self, node_id: u16, blob: BlobRef) -> Result<(), RefusalCode> {
        let now = self.now;
        let mut out = Vec::new();
        self.node_mut(node_id)
            .copier
            .want(now, blob, &mut out)
            .map_err(|r| r.code)?;
        self.handle_outputs(node_id, out);
        Ok(())
    }

    fn load(&mut self, node_id: u16, load_id: u64, blob: BlobRef) -> Result<(), RefusalCode> {
        let now = self.now;
        let mut out = Vec::new();
        self.node_mut(node_id)
            .copier
            .load(now, load_id, blob, &mut out)
            .map_err(|r| r.code)?;
        self.handle_outputs(node_id, out);
        Ok(())
    }

    fn crash_and_restart(&mut self, node_id: u16, wipe: bool, start: BlobStart, new_seed: u64) {
        let partition = self.partition;
        let n = self.node_mut(node_id);
        if wipe {
            n.store.wipe();
        } else {
            n.store.crash();
        }
        n.pending_store.clear();
        let mut cfg = n.copier.config().clone();
        cfg.seed = new_seed;
        let members = n.copier.members().clone();
        n.copier = BlobCopier::new(cfg, partition, members, start).unwrap();
        let now = self.now;
        self.node_mut(node_id)
            .copier
            .set_role(now, Role::Primary, 0, false, &mut Vec::new());
        self.in_flight.retain(|p| p.to != node_id);
    }

    fn step_to(&mut self, target: Nanos, tick_every: Nanos) {
        while self.now < target {
            let next_tick = self.now.saturating_add(tick_every).min(target);
            // Deliver all packets due at or before `next_tick` in deterministic order.
            loop {
                let due_idx = self
                    .in_flight
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.deliver_at <= next_tick)
                    .min_by_key(|(_, p)| (p.deliver_at, p.seq))
                    .map(|(i, _)| i);
                let Some(idx) = due_idx else {
                    break;
                };
                let pkt = self.in_flight.swap_remove(idx);
                self.now = self.now.max(pkt.deliver_at);
                if self.cuts.contains(&(pkt.from, pkt.to)) {
                    continue;
                }
                if !self.nodes.contains_key(&pkt.to) {
                    continue;
                }
                let msg = BlobMessage::decode(&pkt.wire).expect("valid wire frame");
                let mut out = Vec::new();
                let now = self.now;
                self.node_mut(pkt.to).copier.receive(now, msg, &mut out);
                self.handle_outputs(pkt.to, out);
                if self.faults.async_store {
                    let ids: Vec<u16> = self.nodes.keys().copied().collect();
                    for id in ids {
                        self.drain_one_store_op(id);
                    }
                }
            }
            self.now = next_tick;
            let ids: Vec<u16> = self.nodes.keys().copied().collect();
            for id in ids {
                if self.faults.async_store {
                    while self.drain_one_store_op(id) {}
                }
                let mut out = Vec::new();
                let now = self.now;
                self.node_mut(id).copier.tick(now, &mut out);
                self.handle_outputs(id, out);
            }
        }
    }

    fn run_for(&mut self, dur: Nanos) {
        let target = self.now.saturating_add(dur);
        self.step_to(target, 10_000_000);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn sha256_helper_matches_standard_vectors() {
    let hex = |d: [u8; 32]| BlobRef { hash: d, len: 0 }.hex();
    assert_eq!(
        hex(sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn members_validation_and_joint_two_set_quorum() {
    assert!(BlobMembers::single([]).is_err());
    assert!(BlobMembers::single([1, 1]).is_err());
    assert!(BlobMembers::single(0..=MAX_REPLICAS).is_err());
    assert!(BlobMembers::single(0..MAX_REPLICAS).is_ok());

    let one = BlobMembers::group(1).unwrap();
    assert_eq!(BlobMembers::quorum_of(1), 1);
    assert_eq!(BlobMembers::whole_quorum_of(1), 1);
    assert!(one.has_quorum(|(r, _)| r == 0));
    assert!(!one.has_sync_quorum((0, 0), |_| true));

    let three = BlobMembers::group(3).unwrap();
    assert_eq!(three.current(), &[(0, 0), (1, 0), (2, 0)]);
    assert_eq!(three.next(), None);
    assert!(!three.has_quorum(|(r, _)| r == 0));
    assert!(three.has_quorum(|(r, _)| r == 0 || r == 2));
    assert!(!three.has_sync_quorum((0, 0), |(r, _)| r == 1));
    assert!(three.has_sync_quorum((0, 0), |(r, _)| r == 1 || r == 2));

    // Joint membership: [0, 1, 2] -> [1, 2, 3].
    let joint = BlobMembers::joint([2, 0, 1], [3, 1, 2]).unwrap();
    assert_eq!(joint.current(), &[(0, 0), (1, 0), (2, 0)]);
    assert_eq!(joint.next(), Some(&[(1, 0), (2, 0), (3, 0)][..]));
    assert_eq!(
        joint.peers((0, 0)).collect::<Vec<_>>(),
        vec![(1, 0), (2, 0), (3, 0)]
    );
    assert!(!joint.has_quorum(|(r, _)| r == 0 || r == 1)); // only 1 of 3 in next
    assert!(!joint.has_quorum(|(r, _)| r == 2 || r == 3)); // only 1 of 3 in current
    assert!(joint.has_quorum(|(r, _)| r == 1 || r == 2)); // 2 of 3 in both
    assert!(joint.has_quorum(|(r, _)| r == 0 || r == 1 || r == 3)); // {0,1} and {1,3}
    assert!(joint.has_sync_quorum((0, 0), |(r, _)| r == 1 || r == 2));
    assert!(joint.has_sync_quorum((3, 0), |(r, _)| r == 1 || r == 2));
    assert!(!joint.has_sync_quorum((0, 0), |(r, _)| r == 1 || r == 3)); // only {1} in current

    // Copier allows a learner outside `current` and rejects invalid sync pins.
    let cfg = BlobConfig::new(1, 9, 1);
    let learner = BlobCopier::new(cfg, 0, three.clone(), BlobStart::Whole).unwrap();
    assert_eq!(learner.member_role(), MemberRole::Learner);
    let mut cfg = BlobConfig::new(1, 0, 1);
    cfg.partitions = 2;
    assert!(
        BlobCopier::new(
            cfg.clone(),
            0,
            three.clone(),
            BlobStart::NotWhole {
                pins: vec![(0, 1), (0, 2)],
            },
        )
        .is_err()
    );
    assert!(
        BlobCopier::new(
            cfg,
            0,
            three,
            BlobStart::NotWhole {
                pins: vec![(0, 1), (1, 2), (2, 3)],
            },
        )
        .is_err()
    );
}

#[test]
fn upload_requires_two_of_three_durable_acks_times_out_when_cut_and_succeeds_after_heal() {
    let mut sim = SimCluster::new_three(256, 11);
    let data = pattern_bytes(1, 1000);

    // Cut both peers from node 0: upload cannot reach quorum and times out Overloaded.
    sim.isolate(0);
    let (blob, _sha) = sim.offer(0, 1, &data, 5_000).unwrap();
    sim.run_for(900_000_000);
    assert!(
        sim.events.is_empty(),
        "must not resolve before offer_timeout"
    );
    assert_eq!(sim.node(0).copier.open_offers(), 1);
    sim.run_for(200_000_000);
    assert_eq!(
        sim.events,
        vec![Event::TimedOut {
            node: 0,
            id: 1,
            blob,
            code: RefusalCode::Overloaded,
        }]
    );
    assert_eq!(sim.node(0).copier.open_offers(), 0);
    assert_eq!(sim.node(0).copier.counters().offers_timed_out, 1);

    // Heal only peer 1 (peer 2 remains cut): 2 of 3 is quorum (f + 1 = 2).
    sim.events.clear();
    sim.heal_both_ways(0, 1);
    let (blob2, _) = sim.offer(0, 2, &data, 5_000).unwrap();
    assert_eq!(blob2, blob);
    sim.run_for(200_000_000);
    assert_eq!(
        sim.events,
        vec![Event::Held {
            node: 0,
            id: 2,
            blob,
            expires: 5_000,
        }]
    );
    assert_eq!(sim.node(0).copier.open_offers(), 0);
    assert!(sim.node(0).store.holds_covering(blob, 5_000));
    assert!(sim.node(1).store.holds_covering(blob, 5_000));
    assert_eq!(sim.node(1).store.get_bytes(blob), Some(&data[..]));
    assert!(!sim.node(2).store.holds_covering(blob, 5_000));
}

#[test]
fn upload_does_not_count_self_until_local_stat_confirms_durability() {
    let members = BlobMembers::group(3).unwrap();
    let cfg = BlobConfig::new(1, 0, 7);
    let mut copier = BlobCopier::new(cfg, 0, members, BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let data = b"hello blob";
    let (blob, sha) = make_blob(data);
    let mut out = Vec::new();
    copier.offer(0, 10, blob, sha, 500, &mut out).unwrap();
    assert_eq!(out.len(), 1);
    let op_id = match &out[0] {
        BlobOutput::Store {
            id,
            op: BlobOp::Stat { blob: b },
        } => {
            assert_eq!(*b, blob);
            *id
        }
        other => panic!("expected Stat, got {other:?}"),
    };
    // Missing locally -> immediately TimedOut(Overloaded), zero Have messages sent.
    out.clear();
    copier.store_done(1, op_id, BlobDone::Stat(None), &mut out);
    assert_eq!(out.len(), 1);
    assert!(matches!(
        &out[0],
        BlobOutput::TimedOut { id: 10, refusal, .. } if refusal.code == RefusalCode::Overloaded
    ));
    assert_eq!(copier.open_offers(), 0);

    // Shorter local expiry -> refused without sending Have.
    out.clear();
    copier.offer(2, 11, blob, sha, 500, &mut out).unwrap();
    let BlobOutput::Store { id: op_id, .. } = out[0] else {
        panic!("expected Stat");
    };
    out.clear();
    copier.store_done(
        3,
        op_id,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 499,
        })),
        &mut out,
    );
    assert!(matches!(
        &out[0],
        BlobOutput::TimedOut { id: 11, refusal, .. } if refusal.code == RefusalCode::Overloaded
    ));

    // Wrong local sha256 -> refused without sending Have.
    out.clear();
    copier.offer(4, 12, blob, sha, 500, &mut out).unwrap();
    let BlobOutput::Store { id: op_id, .. } = out[0] else {
        panic!("expected Stat");
    };
    out.clear();
    let mut bad_sha = sha;
    bad_sha[0] ^= 0xff;
    copier.store_done(
        5,
        op_id,
        BlobDone::Stat(Some(BlobStat {
            sha256: bad_sha,
            expires: 500,
        })),
        &mut out,
    );
    assert!(matches!(
        &out[0],
        BlobOutput::TimedOut { id: 12, refusal, .. } if refusal.code == RefusalCode::Overloaded
    ));
}

#[test]
fn upload_extends_deadline_on_forward_progress_only() {
    // 1) Healthy slow multi-chunk transfer exceeding `offer_timeout` succeeds.
    let members = BlobMembers::group(3).unwrap();
    let configs = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(1, r, u64::from(r) + 1);
            c.chunk = 64;
            c.window = 1;
            c.retry = 50_000_000;
            c.pause = 100_000_000;
            c.offer_timeout = 200_000_000;
            c.load_timeout = 200_000_000;
            c
        })
        .collect();
    let mut sim = SimCluster::new_with_configs(0, &members, configs, BTreeMap::new(), 42);
    sim.faults.min_delay = 25_000_000;
    sim.faults.max_delay = 25_000_000;
    sim.cut_both_ways(0, 2);
    // 8 chunks * 50ms RTT = ~400ms > 200ms offer_timeout.
    let data = pattern_bytes(9, 512);
    let (blob, _) = sim.offer(0, 1, &data, 0).unwrap();
    sim.run_for(1_000_000_000);
    assert!(sim.events.iter().any(|e| matches!(
        e,
        Event::Held {
            node: 0,
            id: 1,
            blob: b,
            expires: 0
        } if *b == blob
    )));

    // 2) Peer stuck re-requesting offset 0 does NOT extend offer_timeout.
    let mut cfg = BlobConfig::new(1, 0, 5);
    cfg.chunk = 64;
    cfg.retry = 50_000_000;
    cfg.pause = 100_000_000;
    cfg.offer_timeout = 200_000_000;
    cfg.load_timeout = 200_000_000;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut store = SimBlobStore::new_shared();
    let (blob, sha) = store.put(&data, 0);
    let mut out = Vec::new();
    copier.offer(0, 1, blob, sha, 0, &mut out).unwrap();
    let BlobOutput::Store { id, op } = out.remove(0) else {
        panic!("expected Stat");
    };
    let done = store.exec(op);
    copier.store_done(0, id, done, &mut out);
    // Repeatedly request offset 0 at 100ms, 150ms, 200ms, 250ms, 300ms.
    let mut timed_out = false;
    for step in 1..=8u64 {
        let now = step * 50_000_000;
        out.clear();
        copier.receive(
            now,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: step,
                body: BlobBody::Want { blob, offset: 0 },
            },
            &mut out,
        );
        for item in std::mem::take(&mut out) {
            if let BlobOutput::Store { id, op } = item {
                let d = store.exec(op);
                copier.store_done(now, id, d, &mut out);
            }
        }
        out.clear();
        copier.tick(now, &mut out);
        if out
            .iter()
            .any(|o| matches!(o, BlobOutput::TimedOut { id: 1, .. }))
        {
            timed_out = true;
            break;
        }
    }
    assert!(
        timed_out,
        "looping Want(offset=0) must not keep an offer alive forever"
    );
}

#[test]
fn single_node_group_succeeds_on_local_durability_and_reports_absent_when_whole() {
    let members = BlobMembers::group(1).unwrap();
    let cfg = BlobConfig::new(9, 0, 1);
    let mut sim = SimCluster::new_with_configs(0, &members, vec![cfg], BTreeMap::new(), 1);
    let data = pattern_bytes(7, 300);
    let (blob, _) = sim.offer(0, 1, &data, 777).unwrap();
    assert_eq!(sim.frames_sent, 0);
    assert_eq!(
        sim.events,
        vec![Event::Held {
            node: 0,
            id: 1,
            blob,
            expires: 777,
        }]
    );

    // Missing blob on a whole single-node group reports Absent / NotFound immediately.
    sim.events.clear();
    let (missing, _) = make_blob(b"never stored");
    sim.want(0, missing).unwrap();
    sim.load(0, 5, missing).unwrap();
    assert_eq!(
        sim.events,
        vec![
            Event::Absent {
                node: 0,
                blob: missing,
            },
            Event::LoadFailed {
                node: 0,
                id: 5,
                blob: missing,
                code: RefusalCode::NotFound,
            },
        ]
    );

    // Not-whole single-node group stays not-whole and never reports Absent.
    let mut starts = BTreeMap::new();
    starts.insert(0, BlobStart::NotWhole { pins: vec![(0, 1)] });
    let mut nw =
        SimCluster::new_with_configs(0, &members, vec![BlobConfig::new(9, 0, 2)], starts, 2);
    nw.want(0, missing).unwrap();
    nw.load(0, 1, missing).unwrap();
    nw.run_for(6_000_000_000);
    assert!(!nw.node(0).copier.is_whole());
    assert_eq!(nw.node(0).copier.open_wants(), 1);
    assert_eq!(
        nw.events,
        vec![Event::LoadFailed {
            node: 0,
            id: 1,
            blob: missing,
            code: RefusalCode::Overloaded,
        }]
    );
}

#[test]
fn joint_membership_upload_and_set_members_transition() {
    let joint = BlobMembers::joint([0, 1, 2], [1, 2, 3]).unwrap();
    let configs = (0..4)
        .map(|r| {
            let mut c = BlobConfig::new(3, r, u64::from(r) + 10);
            c.chunk = 128;
            c.retry = 50_000_000;
            c.pause = 200_000_000;
            c.offer_timeout = 2_000_000_000;
            c
        })
        .collect();
    let mut sim = SimCluster::new_with_configs(1, &joint, configs, BTreeMap::new(), 55);
    // Isolate nodes 2 and 3 so only {0, 1} hold the upload (2/3 of old, 1/3 of new).
    sim.isolate(2);
    sim.isolate(3);
    let data = pattern_bytes(33, 400);
    let (blob, _) = sim.offer(0, 1, &data, 0).unwrap();
    sim.run_for(300_000_000);
    assert!(sim.node(1).store.holds_covering(blob, 0));
    assert!(
        sim.events.is_empty(),
        "joint quorum must wait for majority in next set too"
    );

    // Heal node 3: {0, 1} covers old, {1, 3} covers new -> Held!
    sim.heal_both_ways(0, 3);
    sim.run_for(200_000_000);
    assert_eq!(
        sim.events,
        vec![Event::Held {
            node: 0,
            id: 1,
            blob,
            expires: 0,
        }]
    );

    // Offer 2 held only by {0, 1}, then shrink membership back to [0, 1, 2]:
    // the offer was open under [1, 2, 3] and still needs its quorum.
    sim.events.clear();
    sim.isolate(3);
    let data2 = pattern_bytes(34, 200);
    let (blob2, _) = sim.offer(0, 2, &data2, 0).unwrap();
    sim.run_for(200_000_000);
    assert!(sim.events.is_empty());
    let old_only = BlobMembers::group(3).unwrap();
    let mut out = Vec::new();
    let now = sim.now;
    sim.node_mut(0)
        .copier
        .set_members(now, old_only, &mut out)
        .unwrap();
    sim.handle_outputs(0, out);
    // {0, 1} is a quorum of [0, 1, 2] and one of three in the dropped set.
    sim.run_for(20_000_000);
    assert!(
        sim.events.is_empty(),
        "an offer open under a proposed set must not complete on the current set alone"
    );

    // Heal node 2: {0, 1, 2} covers [0, 1, 2], and {1, 2} covers [1, 2, 3] -> Held.
    sim.heal_both_ways(0, 2);
    sim.run_for(400_000_000);
    assert_eq!(
        sim.events,
        vec![Event::Held {
            node: 0,
            id: 2,
            blob: blob2,
            expires: 0,
        }]
    );
}

#[test]
fn expiry_matching_and_upgrade_rules() {
    // Direct check: Held with shorter expiry or staged-for-kept is ignored.
    let cfg = BlobConfig::new(1, 0, 1);
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let data = b"expiry check body";
    let (blob, sha) = make_blob(data);
    let mut out = Vec::new();
    copier.offer(0, 1, blob, sha, 1_000, &mut out).unwrap();
    let BlobOutput::Store { id, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(
        0,
        id,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 1_000,
        })),
        &mut out,
    );
    let ask_to_1 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();

    // Shorter expiry (999 < 1000) does not satisfy offer.
    out.clear();
    copier.receive(
        1,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask_to_1,
            body: BlobBody::Held { blob, expires: 999 },
        },
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(copier.open_offers(), 1);

    // Permanent (0) covers staged (1000).
    copier.receive(
        2,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask_to_1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        &mut out,
    );
    assert!(matches!(out.as_slice(), [BlobOutput::Held { id: 1, .. }]));

    // Permanent offer (expires = 0) rejects staged Held (expires = u64::MAX).
    out.clear();
    copier.offer(10, 2, blob, sha, 0, &mut out).unwrap();
    let BlobOutput::Store { id, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(
        10,
        id,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 0,
        })),
        &mut out,
    );
    let ask2 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();
    out.clear();
    copier.receive(
        11,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask2,
            body: BlobBody::Held {
                blob,
                expires: u64::MAX,
            },
        },
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(copier.open_offers(), 1);

    // End-to-end peer expiry upgrade: peer 1 holds staged 500, node 0 offers 1500 then 0.
    let mut sim = SimCluster::new_three(64, 99);
    sim.cut_both_ways(0, 2);
    sim.node_mut(1).store.put(data, 500);
    let (b, _) = sim.offer(0, 1, data, 1_500).unwrap();
    sim.run_for(200_000_000);
    assert!(sim.node(1).store.holds_covering(b, 1_500));
    assert_eq!(sim.node(1).store.durable[&Key::from(b)].expires, 1_500);
    sim.offer(0, 2, data, 0).unwrap();
    sim.run_for(200_000_000);
    assert_eq!(sim.node(1).store.durable[&Key::from(b)].expires, 0);
}

#[test]
fn missing_pinned_blob_fetched_and_sha256_verified_with_shared_loads() {
    let mut sim = SimCluster::new_three(128, 21);
    let data = pattern_bytes(5, 1_234);
    let (blob, _) = sim.node_mut(2).store.put(&data, 9_000);
    sim.cut_both_ways(0, 1);

    // Duplicate `want` is idempotent and shares a single transfer with two loads.
    sim.want(0, blob).unwrap();
    sim.want(0, blob).unwrap();
    assert_eq!(sim.node(0).copier.open_wants(), 1);
    sim.load(0, 100, blob).unwrap();
    sim.load(0, 101, blob).unwrap();
    assert_eq!(sim.node(0).copier.open_loads(), 2);

    sim.run_for(300_000_000);
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
    assert_eq!(sim.node(0).store.durable[&Key::from(blob)].expires, 9_000);
    assert_eq!(
        sim.events,
        vec![
            Event::Fetched {
                node: 0,
                blob,
                expires: 9_000,
            },
            Event::LoadReady {
                node: 0,
                id: 100,
                blob,
                expires: 9_000,
            },
            Event::LoadReady {
                node: 0,
                id: 101,
                blob,
                expires: 9_000,
            },
        ]
    );
    assert_eq!(sim.node(0).copier.open_wants(), 0);
    assert_eq!(sim.node(0).copier.open_loads(), 0);
}

#[test]
fn corrupt_chunk_crc_mismatch_rejected_and_retried() {
    // Two peers hold the body; first two chunks have wire bit-flips.
    let mut sim = SimCluster::new_three(128, 31);
    let data = pattern_bytes(12, 700);
    let (blob, _) = sim.node_mut(1).store.put(&data, 0);
    sim.node_mut(2).store.put(&data, 0);
    sim.corrupt_next_chunks = 2;

    sim.want(0, blob).unwrap();
    sim.run_for(500_000_000);
    assert!(sim.node(0).copier.counters().bad_chunks >= 2);
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
    assert!(sim.events.contains(&Event::Fetched {
        node: 0,
        blob,
        expires: 0,
    }));

    // Single peer holds the body; transient bit flip still recovers after cooldown.
    let mut sim2 = SimCluster::new_three(128, 32);
    let (blob2, _) = sim2.node_mut(1).store.put(&data, 0);
    sim2.cut_both_ways(0, 2);
    sim2.corrupt_next_chunks = 1;
    sim2.want(0, blob2).unwrap();
    sim2.run_for(500_000_000);
    assert_eq!(sim2.node(0).copier.counters().bad_chunks, 1);
    assert_eq!(sim2.node(0).store.get_bytes(blob2), Some(&data[..]));
}

#[test]
fn corrupt_body_valid_crc_bad_sha256_rejected_on_finish_and_retried_from_honest_peer() {
    let mut sim = SimCluster::new_three(128, 41);
    let data = pattern_bytes(77, 512);
    let (blob, _) = sim.node_mut(1).store.put(&data, 0);
    sim.node_mut(2).store.put(&data, 0);
    // Peer 1 returns tampered bytes with freshly computed matching CRC-32C.
    sim.node_mut(1).store.tamper_reads = true;

    sim.want(0, blob).unwrap();
    sim.run_for(600_000_000);
    assert!(
        sim.node(0).copier.counters().bad_bodies >= 1,
        "FinishCopy must reject tampered body"
    );
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
    assert!(sim.events.contains(&Event::Fetched {
        node: 0,
        blob,
        expires: 0,
    }));
}

#[test]
fn lying_peer_with_fake_sha256_header_conflict_recovers_from_honest_peer() {
    let mut sim = SimCluster::new_three(128, 43);
    // 8 chunks (> window of 4) so peer 1 only completes the first half before cut.
    let data = pattern_bytes(88, 1_024);
    let (blob, real_sha) = sim.node_mut(1).store.put(&data, 0);
    sim.node_mut(2).store.put(&data, 0);
    let mut fake_sha = real_sha;
    fake_sha[31] ^= 0x55;
    sim.node_mut(1).store.forge_sha256 = Some(fake_sha);
    // Cut peer 2 initially so node 0 writes chunks 0..512 under peer 1's fake sha256,
    // then swap cuts so peer 2 triggers a SHA-256 conflict on chunk 512.
    sim.cut_both_ways(0, 2);
    sim.want(0, blob).unwrap();
    sim.step_to(2_500_000, 2_500_000);
    assert!(!sim.node(0).store.in_progress.is_empty());
    sim.cut_both_ways(0, 1);
    sim.heal_both_ways(0, 2);
    sim.run_for(1_500_000_000);
    assert!(sim.node(0).copier.counters().bad_chunks >= 1);
    assert!(sim.node(0).store.aborted_count >= 1);
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
    assert!(sim.events.contains(&Event::Fetched {
        node: 0,
        blob,
        expires: 0,
    }));
}

#[test]
fn absent_requires_quorum_of_whole_replicas_and_not_whole_never_votes_absent() {
    let members = BlobMembers::group(3).unwrap();
    let configs: Vec<BlobConfig> = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(5, r, u64::from(r) + 1);
            c.retry = 50_000_000;
            c.pause = 150_000_000;
            c.load_timeout = 400_000_000;
            c
        })
        .collect();
    let mut starts = BTreeMap::new();
    starts.insert(1, BlobStart::NotWhole { pins: vec![(0, 5)] });
    let mut sim = SimCluster::new_with_configs(0, &members, configs, starts, 17);
    let (missing, _) = make_blob(b"does not exist");

    // Node 0 is whole, node 1 is NOT whole, node 2 is cut.
    sim.cut_both_ways(0, 2);
    sim.cut_both_ways(1, 2);
    sim.want(0, missing).unwrap();
    sim.load(0, 1, missing).unwrap();
    sim.run_for(600_000_000);
    // Node 1 never sent BlobNone, so node 0 must NOT conclude Absent!
    assert_eq!(sim.node(0).copier.open_wants(), 1);
    assert_eq!(
        sim.events,
        vec![Event::LoadFailed {
            node: 0,
            id: 1,
            blob: missing,
            code: RefusalCode::Overloaded,
        }]
    );

    // Heal node 2 (whole): {0, 2} = 2 whole replicas -> Absent + NotFound.
    // Wait slightly past 2 * pause (300ms) for the round-trip after backoff,
    // while staying below load_timeout (400ms).
    sim.events.clear();
    sim.heal_both_ways(0, 2);
    sim.load(0, 2, missing).unwrap();
    sim.run_for(350_000_000);
    assert!(sim.events.contains(&Event::Absent {
        node: 0,
        blob: missing,
    }));
    assert!(sim.events.contains(&Event::LoadFailed {
        node: 0,
        id: 2,
        blob: missing,
        code: RefusalCode::NotFound,
    }));

    // Not-whole node 1 asks for missing blob: 1 whole peer (0) is NOT enough;
    // both whole peers (0 and 2) answering BlobNone IS enough (2 == f + 1).
    sim.events.clear();
    sim.want(1, missing).unwrap();
    sim.run_for(300_000_000);
    assert_eq!(
        sim.node(1).copier.open_wants(),
        1,
        "one whole peer must not make a not-whole node declare Absent"
    );
    sim.heal_both_ways(1, 2);
    sim.run_for(400_000_000);
    assert!(sim.events.contains(&Event::Absent {
        node: 1,
        blob: missing,
    }));
}

#[test]
fn not_whole_want_with_one_whole_none_resolves_once_self_becomes_whole() {
    let members = BlobMembers::group(3).unwrap();
    let configs: Vec<BlobConfig> = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(5, r, u64::from(r) + 50);
            c.retry = 40_000_000;
            c.pause = 120_000_000;
            c
        })
        .collect();
    let mut starts = BTreeMap::new();
    starts.insert(0, BlobStart::NotWhole { pins: vec![(0, 1)] });
    let mut sim = SimCluster::new_with_configs(0, &members, configs, starts, 77);
    sim.node_mut(1).copier.set_pin(0, 5).unwrap();
    sim.node_mut(2).copier.set_pin(0, 5).unwrap();
    let (missing, _) = make_blob(b"phantom");

    // Isolate peer 2 while node 0 collects BlobNone from peer 1.
    sim.cut_both_ways(0, 2);
    sim.want(0, missing).unwrap();
    sim.run_for(200_000_000);
    assert!(!sim.node(0).copier.is_whole());
    assert_eq!(sim.node(0).copier.open_wants(), 1);

    // Let peer 2 finish covering empty list (making node 0 whole) and verify Absent fires.
    sim.heal_both_ways(0, 2);
    sim.run_for(300_000_000);
    assert!(sim.node(0).copier.is_whole());
    assert!(sim.events.contains(&Event::Whole { node: 0 }));
    assert!(sim.events.contains(&Event::Absent {
        node: 0,
        blob: missing,
    }));
}

#[test]
fn lost_disk_replica_syncs_paginated_lists_from_both_other_whole_peers_and_survives_second_loss() {
    let members = BlobMembers::group(3).unwrap();
    let configs: Vec<BlobConfig> = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(11, r, u64::from(r) + 7);
            c.chunk = 128;
            c.names_page = 3; // force multi-page pagination
            c.taking = 4; // force backpressure on List pagination
            c.incoming = 2;
            c.window = 2;
            c.retry = 40_000_000;
            c.pause = 120_000_000;
            c
        })
        .collect();
    let mut sim = SimCluster::new_with_configs(2, &members, configs, BTreeMap::new(), 123);

    // Seed 10 blobs split across peers: some only on peer 1, some only on peer 2,
    // some on both, including staged, kept, and zero-byte bodies.
    let mut expected: Vec<(BlobRef, Vec<u8>, u64)> = Vec::new();
    for i in 0..10u64 {
        let len = if i == 0 { 0 } else { (i as usize) * 97 };
        let bytes = pattern_bytes(1000 + i, len);
        let exp = if i.is_multiple_of(2) {
            0
        } else {
            50_000 + i * 100
        };
        let (b, _) = make_blob(&bytes);
        if i % 3 != 1 {
            sim.node_mut(1).store.put(&bytes, exp);
        }
        if !i.is_multiple_of(3) {
            sim.node_mut(2).store.put(&bytes, exp);
        }
        expected.push((b, bytes, exp));
    }

    // Node 0 loses its disk and restarts not-whole requiring pins (0, 10) and (1, 5).
    sim.crash_and_restart(
        0,
        true,
        BlobStart::NotWhole {
            pins: vec![(1, 5), (0, 10)], // deliberately unsorted; copier normalizes
        },
        999,
    );
    // Peer 1 pins are behind -> replies covers = false.
    sim.node_mut(1).copier.set_pin(0, 9).unwrap();
    sim.node_mut(1).copier.set_pin(1, 5).unwrap();
    sim.cut_both_ways(0, 2);
    sim.run_for(300_000_000);
    assert!(!sim.node(0).copier.is_whole());
    assert!(sim.node(0).store.durable.is_empty());

    // Advance peer 1's pin checkpoint: peer 1 covers, peer 2 still cut -> still NOT whole!
    sim.node_mut(1).copier.set_pin(0, 10).unwrap();
    sim.run_for(500_000_000);
    assert!(
        !sim.node(0).copier.is_whole(),
        "in a 3-node group both other whole peers must cover"
    );

    // While not whole, node 0 still takes a live upload and serves what it holds.
    let live_data = pattern_bytes(555, 250);
    let (live_blob, _) = sim.offer(1, 77, &live_data, 0).unwrap();
    sim.run_for(300_000_000);
    assert!(sim.events.contains(&Event::Held {
        node: 1,
        id: 77,
        blob: live_blob,
        expires: 0,
    }));
    assert_eq!(sim.node(0).store.get_bytes(live_blob), Some(&live_data[..]));

    // Heal peer 2 with covering pins: node 0 finishes merging both lists and becomes whole.
    sim.node_mut(2).copier.set_pin(0, 12).unwrap();
    sim.node_mut(2).copier.set_pin(1, 8).unwrap();
    sim.heal_both_ways(0, 2);
    sim.run_for(1_500_000_000);
    assert!(sim.node(0).copier.is_whole());
    assert_eq!(
        sim.events
            .iter()
            .filter(|e| matches!(e, Event::Whole { node: 0 }))
            .count(),
        1
    );
    for (b, bytes, exp) in &expected {
        assert_eq!(sim.node(0).store.get_bytes(*b), Some(&bytes[..]));
        assert!(sim.node(0).store.holds_covering(*b, *exp));
    }
    let n0 = sim.node(0);
    assert!(
        n0.peak_sync > 0 && n0.peak_sync <= 4,
        "sync budget bound respected"
    );
    assert!(n0.peak_active > 0 && n0.peak_active <= 2);
    assert!(n0.peak_in_flight_chunks > 0 && n0.peak_in_flight_chunks <= 4);
    assert!(n0.peak_taking <= 4);
    assert!(sim.node(1).peak_serving <= sim.node(1).copier.config().serving);

    // Now wipe peer 1's disk: every blob still loads from node 0!
    sim.crash_and_restart(
        1,
        true,
        BlobStart::NotWhole {
            pins: vec![(0, 10)],
        },
        1001,
    );
    sim.node_mut(0).copier.set_pin(0, 10).unwrap();
    sim.cut_both_ways(1, 2);
    for (i, (b, bytes, _)) in expected.iter().enumerate() {
        sim.load(1, i as u64 + 1, *b).unwrap();
        sim.run_for(300_000_000);
        assert_eq!(sim.node(1).store.get_bytes(*b), Some(&bytes[..]));
    }
}

#[test]
fn sync_completes_when_listed_staged_blob_is_swept_on_whole_quorum() {
    let members = BlobMembers::group(3).unwrap();
    let configs: Vec<BlobConfig> = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(12, r, u64::from(r) + 1);
            c.chunk = 64;
            c.retry = 40_000_000;
            c.pause = 120_000_000;
            c
        })
        .collect();
    let mut starts = BTreeMap::new();
    starts.insert(0, BlobStart::NotWhole { pins: vec![(0, 1)] });
    let mut sim = SimCluster::new_with_configs(0, &members, configs, starts, 202);
    sim.node_mut(1).copier.set_pin(0, 1).unwrap();
    sim.node_mut(2).copier.set_pin(0, 1).unwrap();
    let (ephemeral, _) = sim.node_mut(1).store.put(b"ephemeral staged", 100);
    sim.node_mut(2).store.put(b"ephemeral staged", 100);
    sim.faults.min_delay = 5_000_000;
    sim.faults.max_delay = 5_000_000;

    // Trigger List at t=10ms, deliver List at t=15ms, deliver Names at t=20ms;
    // sweep both whole peers at t=22ms before Want arrives at t=25ms.
    sim.step_to(22_000_000, 10_000_000);
    assert_eq!(sim.node(0).copier.sync_pending(), 1);
    assert!(sim.node(0).store.get_bytes(ephemeral).is_none());
    assert_eq!(sim.node_mut(1).store.sweep(200), 1);
    assert_eq!(sim.node_mut(2).store.sweep(200), 1);
    sim.run_for(600_000_000);
    assert!(sim.node(0).copier.is_whole());
    assert!(sim.node(0).store.get_bytes(ephemeral).is_none());
}

#[test]
fn enter_not_whole_after_snapshot_skip_resets_wholeness_and_resyncs() {
    let mut sim = SimCluster::new_three(128, 61);
    assert!(sim.node(0).copier.is_whole());
    let data = pattern_bytes(61, 300);
    let (blob, _) = sim.node_mut(2).store.put(&data, 0);
    sim.node_mut(1).copier.set_pin(0, 50).unwrap();
    sim.node_mut(2).copier.set_pin(0, 50).unwrap();

    sim.cut_both_ways(0, 2);
    let now = sim.now;
    let mut out = Vec::new();
    sim.node_mut(0)
        .copier
        .enter_not_whole(now, vec![(0, 50)], &mut out)
        .unwrap();
    sim.handle_outputs(0, out);
    assert!(!sim.node(0).copier.is_whole());

    // While not whole, node 0 answers List with covers = false.
    let mut reply = Vec::new();
    let now = sim.now;
    sim.node_mut(0).copier.receive(
        now,
        BlobMessage {
            cluster_id: 7,
            partition: 3,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 99,
            body: BlobBody::List {
                after: None,
                max: 10,
                pins: vec![],
            },
        },
        &mut reply,
    );
    assert!(matches!(
        reply.as_slice(),
        [BlobOutput::Send {
            to: 1,
            message: BlobMessage {
                ask: 99,
                body: BlobBody::Names { covers: false, .. },
                ..
            }
        }]
    ));

    sim.heal_both_ways(0, 2);
    sim.run_for(600_000_000);
    assert!(sim.node(0).copier.is_whole());
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
}

#[test]
fn crash_mid_copy_never_leaves_half_a_body_and_recovers_on_restart() {
    let mut sim = SimCluster::new_three(64, 71);
    sim.cut_both_ways(0, 2);
    sim.faults.min_delay = 10_000_000;
    sim.faults.max_delay = 10_000_000;
    let data = pattern_bytes(71, 640); // 10 chunks
    let (blob, _) = sim.offer(0, 1, &data, 0).unwrap();

    // Advance until node 1 has started writing chunks but has not finished.
    sim.step_to(35_000_000, 5_000_000);
    assert!(!sim.node(1).store.in_progress.is_empty());
    assert!(sim.node(1).store.get_bytes(blob).is_none());

    // Crash node 1 and restart fresh copier on the same store.
    sim.crash_and_restart(1, false, BlobStart::Whole, 777);
    assert!(sim.node(1).store.in_progress.is_empty());
    assert!(sim.node(1).store.get_bytes(blob).is_none());

    // Node 0 retries Have and completes the upload cleanly.
    sim.run_for(800_000_000);
    assert_eq!(sim.node(1).store.get_bytes(blob), Some(&data[..]));
    assert!(sim.events.iter().any(|e| matches!(
        e,
        Event::Held {
            node: 0,
            id: 1,
            blob: b,
            ..
        } if *b == blob
    )));
}

#[test]
fn bounds_enforcement_offers_incoming_window_wanted_loads_taking_serving() {
    // 1) Default 256 offers bound: 257th refused Overloaded.
    let cfg = BlobConfig::new(1, 0, 1);
    assert_eq!(cfg.offers, 256);
    assert_eq!(cfg.incoming, 4);
    assert_eq!(cfg.window, 4);
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut out = Vec::new();
    for i in 0..256u64 {
        let (b, s) = make_blob(&i.to_le_bytes());
        copier.offer(0, i, b, s, 0, &mut out).unwrap();
    }
    // Duplicate id refused BadMessage.
    let (b_dup, s_dup) = make_blob(&0u64.to_le_bytes());
    assert_eq!(
        copier
            .offer(0, 0, b_dup, s_dup, 0, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::BadMessage
    );
    // 257th offer refused Overloaded.
    let (b_over, s_over) = make_blob(b"257th");
    assert_eq!(
        copier
            .offer(0, 256, b_over, s_over, 0, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::Overloaded
    );
    assert_eq!(copier.open_offers(), 256);

    // 2) Incoming (4) and window (4) bounds: 6 large bodies requested -> at most 4 active
    //    and at most 4 chunks asked ahead per body (16 total, <= 16 MiB at chunk = 1 MiB).
    let mut c_big = BlobConfig::new(1, 0, 2);
    c_big.chunk = 1 << 20;
    c_big.max_frame = 4 << 20;
    c_big.validate().unwrap();
    assert_eq!(c_big.incoming * c_big.window * c_big.chunk, 16 << 20);
    let mut big =
        BlobCopier::new(c_big, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    out.clear();
    for i in 0..6u8 {
        let b = BlobRef {
            hash: [i + 1; 32],
            len: 10 << 20, // 10 chunks each
        };
        big.want(0, b, &mut out).unwrap();
    }
    let stats: Vec<BlobOpId> = out
        .drain(..)
        .map(|o| match o {
            BlobOutput::Store { id, .. } => id,
            other => panic!("expected Stat, got {other:?}"),
        })
        .collect();
    let mut wants_per_blob: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for id in stats {
        big.store_done(0, id, BlobDone::Stat(None), &mut out);
    }
    for o in &out {
        if let BlobOutput::Send {
            message:
                BlobMessage {
                    body: BlobBody::Want { blob, .. },
                    ..
                },
            ..
        } = o
        {
            *wants_per_blob.entry(blob.hash).or_default() += 1;
        }
    }
    assert_eq!(big.active_transfers(), 4);
    assert_eq!(big.in_flight_chunks(), 16);
    assert_eq!(wants_per_blob.len(), 4);
    assert!(wants_per_blob.values().all(|&n| n == 4));

    // 3) Tight wanted, loads, taking, and serving bounds.
    let mut tight = BlobConfig::new(1, 0, 3);
    tight.wanted = 2;
    tight.loads = 2;
    tight.taking = 2;
    tight.serving = 2;
    tight.partitions = 2;
    let mut tc =
        BlobCopier::new(tight, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    out.clear();
    tc.set_pin(0, 1).unwrap();
    tc.set_pin(1, 1).unwrap();
    assert_eq!(tc.set_pin(2, 1).unwrap_err().code, RefusalCode::Overloaded);

    let mk = |n: u8| BlobRef {
        hash: [n; 32],
        len: 100,
    };
    tc.want(0, mk(1), &mut out).unwrap();
    tc.want(0, mk(2), &mut out).unwrap();
    assert_eq!(
        tc.want(0, mk(3), &mut out).unwrap_err().code,
        RefusalCode::Overloaded
    );

    tc.load(0, 1, mk(1), &mut out).unwrap();
    assert_eq!(
        tc.load(0, 1, mk(2), &mut out).unwrap_err().code,
        RefusalCode::BadMessage
    );
    tc.load(0, 2, mk(2), &mut out).unwrap();
    assert_eq!(
        tc.load(0, 3, mk(3), &mut out).unwrap_err().code,
        RefusalCode::Overloaded
    );

    // Serving cap = 2: 3rd peer Want is dropped and counted.
    out.clear();
    for i in 0..3u64 {
        tc.receive(
            0,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: 100 + i,
                body: BlobBody::Want {
                    blob: mk(10 + i as u8),
                    offset: 0,
                },
            },
            &mut out,
        );
    }
    assert_eq!(tc.serving(), 2);
    assert_eq!(tc.counters().dropped_overloaded, 1);

    // Drain the 2 serving ops, then test taking cap = 2.
    for o in std::mem::take(&mut out) {
        if let BlobOutput::Store { id, .. } = o {
            tc.store_done(0, id, BlobDone::ReadRaw(None), &mut out);
        }
    }
    assert_eq!(tc.serving(), 0);
    for i in 0..3u8 {
        out.clear();
        tc.receive(
            0,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: 200 + u64::from(i),
                body: BlobBody::Have {
                    scope: 0,
                    blob: mk(20 + i),
                    sha256: [20 + i; 32],
                    expires: 0,
                },
            },
            &mut out,
        );
        for o in std::mem::take(&mut out) {
            if let BlobOutput::Store { id, .. } = o {
                tc.store_done(0, id, BlobDone::Stat(None), &mut out);
            }
        }
    }
    assert_eq!(tc.taking(), 2);
    assert_eq!(tc.counters().dropped_overloaded, 2);

    // 4) Head-of-line demotion: 4 silently stalled wants do not starve a 5th fetchable blob.
    let members = BlobMembers::group(3).unwrap();
    let configs: Vec<BlobConfig> = (0..3)
        .map(|r| {
            let mut c = BlobConfig::new(8, r, u64::from(r) + 1);
            c.incoming = 4;
            c.chunk = 64;
            c.retry = 30_000_000;
            c.pause = 100_000_000;
            c
        })
        .collect();
    let mut starts = BTreeMap::new();
    starts.insert(
        1,
        BlobStart::NotWhole {
            pins: vec![(0, 99)],
        },
    );
    let mut hol = SimCluster::new_with_configs(0, &members, configs, starts, 303);
    hol.cut_both_ways(0, 2);
    hol.cut_both_ways(1, 2);
    for i in 0..4u8 {
        hol.want(
            0,
            BlobRef {
                hash: [i + 1; 32],
                len: 64,
            },
        )
        .unwrap();
    }
    let good_bytes = b"fifth blob succeeds despite four stalled ones";
    let (good_blob, _) = hol.node_mut(1).store.put(good_bytes, 0);
    hol.want(0, good_blob).unwrap();
    hol.run_for(500_000_000);
    assert_eq!(
        hol.node(0).store.get_bytes(good_blob),
        Some(&good_bytes[..])
    );
}

#[test]
fn zero_byte_blob_upload_want_load_and_bogus_have() {
    let mut sim = SimCluster::new_three(128, 81);
    sim.cut_both_ways(0, 2);
    let (empty_kept, empty_sha) = sim.offer(0, 1, b"", 0).unwrap();
    assert_eq!(empty_kept.len, 0);
    sim.run_for(200_000_000);
    assert!(sim.events.contains(&Event::Held {
        node: 0,
        id: 1,
        blob: empty_kept,
        expires: 0,
    }));
    assert_eq!(sim.node(1).store.get_bytes(empty_kept), Some(&b""[..]));

    // Node 2 fetches 0-byte blob via want + load.
    sim.heal_all();
    sim.want(2, empty_kept).unwrap();
    sim.load(2, 9, empty_kept).unwrap();
    sim.run_for(200_000_000);
    assert_eq!(sim.node(2).store.get_bytes(empty_kept), Some(&b""[..]));
    assert!(sim.events.contains(&Event::Fetched {
        node: 2,
        blob: empty_kept,
        expires: 0,
    }));
    assert!(sim.events.contains(&Event::LoadReady {
        node: 2,
        id: 9,
        blob: empty_kept,
        expires: 0,
    }));

    // Bogus 0-byte Have with wrong sha256 is rejected via FinishCopy::Mismatch without Held.
    let mut sim2 = SimCluster::new_three(128, 82);
    let mut bad_sha = empty_sha;
    bad_sha[0] ^= 0x01;
    let mut out = Vec::new();
    sim2.node_mut(1).copier.receive(
        0,
        BlobMessage {
            cluster_id: 7,
            partition: 3,
            from: 0,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 55,
            body: BlobBody::Have {
                scope: 0,
                blob: empty_kept,
                sha256: bad_sha,
                expires: 999,
            },
        },
        &mut out,
    );
    sim2.handle_outputs(1, out);
    assert_eq!(sim2.node(1).copier.counters().bad_bodies, 1);
    assert!(sim2.node(1).store.get_bytes(empty_kept).is_none());
    assert_eq!(sim2.frames_sent, 0);
}

#[test]
fn mismatched_chunk_sizes_between_peers_copy_intact() {
    let members = BlobMembers::group(3).unwrap();
    let mut c0 = BlobConfig::new(4, 0, 1);
    c0.chunk = 64;
    let mut c1 = BlobConfig::new(4, 1, 2);
    c1.chunk = 256;
    let mut c2 = BlobConfig::new(4, 2, 3);
    c2.chunk = 97; // non-power-of-two chunk size
    for c in [&mut c0, &mut c1, &mut c2] {
        c.retry = 40_000_000;
        c.pause = 150_000_000;
    }
    let mut sim = SimCluster::new_with_configs(0, &members, vec![c0, c1, c2], BTreeMap::new(), 404);
    let a = pattern_bytes(1, 1_111);
    let b = pattern_bytes(2, 1_333);
    let (ba, _) = sim.offer(0, 1, &a, 0).unwrap(); // 64 -> 256 and 97
    let (bb, _) = sim.offer(1, 2, &b, 0).unwrap(); // 256 -> 64 and 97
    sim.want(2, ba).unwrap();
    sim.want(0, bb).unwrap();
    sim.want(2, bb).unwrap();
    sim.run_for(500_000_000);
    for node in [0, 1, 2] {
        assert_eq!(sim.node(node).store.get_bytes(ba), Some(&a[..]));
        assert_eq!(sim.node(node).store.get_bytes(bb), Some(&b[..]));
    }
}

#[test]
fn tenant_scope_mismatch_dropped_and_reported_once_per_peer_until_change() {
    let mut cfg = BlobConfig::new(1, 0, 1);
    cfg.scope = 0xaaaa;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let (blob, sha) = make_blob(b"scoped");
    let send_have = |c: &mut BlobCopier, from: u16, ask: u64, scope: u64| {
        let mut out = Vec::new();
        c.receive(
            0,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from,
                epoch: 0,
                stint: 0,
                view: 0,
                ask,
                body: BlobBody::Have {
                    scope,
                    blob,
                    sha256: sha,
                    expires: 0,
                },
            },
            &mut out,
        );
        out
    };
    // First mismatch from peer 1 reported.
    assert_eq!(
        send_have(&mut copier, 1, 1, 0xbbbb),
        vec![BlobOutput::ScopeMismatch {
            peer: 1,
            scope: 0xbbbb,
        }]
    );
    // Repeated same mismatch from peer 1 suppressed.
    assert!(send_have(&mut copier, 1, 2, 0xbbbb).is_empty());
    // Different mismatch from peer 1 reported.
    assert_eq!(
        send_have(&mut copier, 1, 3, 0xcccc),
        vec![BlobOutput::ScopeMismatch {
            peer: 1,
            scope: 0xcccc,
        }]
    );
    // Matching scope from peer 1 proceeds normally and clears suppression.
    let ok = send_have(&mut copier, 1, 4, 0xaaaa);
    assert!(matches!(
        ok.as_slice(),
        [BlobOutput::Store {
            op: BlobOp::Stat { .. },
            ..
        }]
    ));
    // Subsequent mismatch from peer 1 reported again.
    assert_eq!(
        send_have(&mut copier, 1, 5, 0xcccc),
        vec![BlobOutput::ScopeMismatch {
            peer: 1,
            scope: 0xcccc,
        }]
    );
    assert_eq!(copier.counters().scope_mismatches, 4);
}

#[test]
fn store_full_backs_off_and_store_failure_stops_once_without_retry() {
    // 1) Store Full on FinishCopy does not stop the copier; retries succeed once room opens.
    let mut sim = SimCluster::new_three(128, 91);
    sim.cut_both_ways(0, 2);
    sim.node_mut(1).store.max_staged = Some(0);
    let data = pattern_bytes(91, 200);
    let (blob, _) = sim.node_mut(0).store.put(&data, 5_000);
    sim.want(1, blob).unwrap();
    sim.run_for(200_000_000);
    assert!(!sim.node(1).copier.is_stopped());
    assert!(sim.node(1).copier.counters().store_full >= 1);
    assert!(sim.node(1).store.get_bytes(blob).is_none());

    sim.node_mut(1).store.max_staged = Some(4);
    sim.run_for(400_000_000);
    assert_eq!(sim.node(1).store.get_bytes(blob), Some(&data[..]));

    // 2) Store Failed stops copier permanently, emitting Stopped exactly once.
    sim.node_mut(1).store.fail_next = true;
    let (other, _) = make_blob(b"triggers fail");
    sim.want(1, other).unwrap();
    assert!(sim.node(1).copier.is_stopped());
    assert_eq!(
        sim.events
            .iter()
            .filter(|e| matches!(e, Event::Stopped { node: 1 }))
            .count(),
        1
    );
    let mut out = Vec::new();
    let now = sim.now;
    let (b2, s2) = make_blob(b"after stop");
    assert_eq!(
        sim.node_mut(1)
            .copier
            .offer(now, 99, b2, s2, 0, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::Stopped
    );
    assert_eq!(
        sim.node_mut(1)
            .copier
            .want(now, b2, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::Stopped
    );
    assert_eq!(
        sim.node_mut(1)
            .copier
            .load(now, 99, b2, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::Stopped
    );
    assert_eq!(
        sim.node_mut(1).copier.set_pin(0, 99).unwrap_err().code,
        RefusalCode::Stopped
    );
    sim.node_mut(1).copier.tick(now + 1_000_000_000, &mut out);
    sim.node_mut(1)
        .copier
        .store_done(now, BlobOpId(999), BlobDone::Failed, &mut out);
    assert!(out.is_empty(), "stopped copier emits nothing further");
}

#[test]
fn adversarial_peer_messages_never_panic_or_create_false_quorum() {
    let members = BlobMembers::group(5).unwrap();
    let cfg = BlobConfig::new(7, 0, 123);
    let mut copier =
        BlobCopier::new(cfg, 4, members, BlobStart::NotWhole { pins: vec![(0, 1)] }).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut out = Vec::new();
    let (blob, sha) = make_blob(b"target body");

    // Start an offer on a 5-node group (quorum = 3: self + 2 distinct peers).
    copier.offer(100, 1, blob, sha, 0, &mut out).unwrap();
    let BlobOutput::Store { id, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(
        100,
        id,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 0,
        })),
        &mut out,
    );
    let ask1 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();

    // Duplicate Held from peer 1 must only count once (2 < 3).
    for _ in 0..5 {
        out.clear();
        copier.receive(
            110,
            BlobMessage {
                cluster_id: 7,
                partition: 4,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: ask1,
                body: BlobBody::Held { blob, expires: 0 },
            },
            &mut out,
        );
        assert!(out.is_empty());
    }
    assert_eq!(copier.open_offers(), 1);

    // Peer 2 spoofing peer 1's ask is rejected.
    copier.receive(
        111,
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 2,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(copier.open_offers(), 1);

    // Trigger sync List request to obtain peer 1's list ask.
    out.clear();
    copier.tick(120, &mut out);
    let list_ask = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to: 1,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::List { .. },
                        ..
                    },
            } => Some(*ask),
            _ => None,
        })
        .unwrap();

    // Feed directly-constructed malformed and adversarial messages.
    let bad_msgs = [
        // Wrong cluster
        BlobMessage {
            cluster_id: 999,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        // Wrong partition
        BlobMessage {
            cluster_id: 7,
            partition: 5,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        // Self sender
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 0,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        // Non-member sender
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 42,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Held { blob, expires: 0 },
        },
        // Want offset past len
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Want { blob, offset: 999 },
        },
        // Chunk offset + len overflow
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 2,
            body: BlobBody::Chunk {
                blob: BlobRef {
                    hash: [1; 32],
                    len: u64::MAX,
                },
                sha256: [1; 32],
                expires: 0,
                offset: u64::MAX - 1,
                crc: 0,
                chunk: Bytes::from_static(b"1234"),
            },
        },
        // Empty chunk before EOF
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 3,
            body: BlobBody::Chunk {
                blob,
                sha256: sha,
                expires: 0,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
        },
        // List with max = 0
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 4,
            body: BlobBody::List {
                after: None,
                max: 0,
                pins: vec![],
            },
        },
        // List with unsorted pins
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 5,
            body: BlobBody::List {
                after: None,
                max: 10,
                pins: vec![(2, 1), (1, 1)],
            },
        },
        // Non-progressing Names (covers=true, end=false, entries=[])
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: list_ask,
            body: BlobBody::Names {
                covers: true,
                end: false,
                entries: vec![],
            },
        },
        // Unsorted Names
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: list_ask,
            body: BlobBody::Names {
                covers: true,
                end: true,
                entries: vec![
                    BlobName {
                        blob: BlobRef {
                            hash: [2; 32],
                            len: 1,
                        },
                        expires: 0,
                    },
                    BlobName {
                        blob: BlobRef {
                            hash: [1; 32],
                            len: 1,
                        },
                        expires: 0,
                    },
                ],
            },
        },
        // Oversized Names (> requested max = 128)
        BlobMessage {
            cluster_id: 7,
            partition: 4,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: list_ask,
            body: BlobBody::Names {
                covers: true,
                end: true,
                entries: (0..257u64)
                    .map(|len| BlobName {
                        blob: BlobRef { hash: [1; 32], len },
                        expires: 0,
                    })
                    .collect(),
            },
        },
    ];
    for msg in bad_msgs {
        out.clear();
        // Deliberately pass backwards timestamp on some calls to confirm no underflow.
        copier.receive(50, msg, &mut out);
        assert!(out.is_empty());
    }
    // Unknown BlobOpId and backwards tick do not panic.
    copier.store_done(10, BlobOpId(99_999), BlobDone::Done, &mut out);
    copier.tick(0, &mut out);
    assert!(!copier.is_stopped());
    assert!(!copier.is_whole());
    assert_eq!(copier.counters().anomalies, 1);
}

#[test]
fn wire_version_gating_and_zero_copy_chunk_passthrough() {
    // 1) All wire frames produced in upload + fetch + sync respect BlobMessage tag partitioning.
    let mut sim = SimCluster::new_three(128, 121);
    sim.faults.check_versions = true;
    let data = pattern_bytes(121, 600);
    let (blob, _) = sim.offer(0, 1, &data, 0).unwrap();
    sim.run_for(200_000_000);
    sim.crash_and_restart(2, true, BlobStart::NotWhole { pins: vec![] }, 555);
    sim.run_for(400_000_000);
    assert!(sim.node(2).copier.is_whole());
    assert_eq!(sim.node(2).store.get_bytes(blob), Some(&data[..]));
    assert!(sim.frames_sent >= 10);

    // 2) Zero-copy: chunk Bytes slice passed to BlobOp::Write points directly into the
    //    decoded wire frame buffer without copying payload bytes.
    let mut cfg = BlobConfig::new(1, 0, 9);
    cfg.chunk = 512;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let payload = pattern_bytes(222, 512);
    let (blob, sha) = make_blob(&payload);
    let mut out = Vec::new();
    copier.want(0, blob, &mut out).unwrap();
    let BlobOutput::Store { id: stat_id, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(0, stat_id, BlobDone::Stat(None), &mut out);
    let (peer, ask) = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to, message } => Some((*to, message.ask)),
            _ => None,
        })
        .unwrap();
    let chunk_msg = BlobMessage {
        cluster_id: 1,
        partition: 0,
        from: peer,
        epoch: 0,
        stint: 0,
        view: 0,
        ask,
        body: BlobBody::Chunk {
            blob,
            sha256: sha,
            expires: 0,
            offset: 0,
            crc: crc32c(&payload),
            chunk: Bytes::from(payload.clone()),
        },
    };
    let mut encoded = Vec::new();
    chunk_msg.encode(&mut encoded);
    let wire = Bytes::from(encoded);
    let expected_ptr = wire.as_ptr() as usize + BlobMessage::CHUNK_OVERHEAD;
    let decoded = BlobMessage::decode(&wire).unwrap();

    out.clear();
    copier.receive(1, decoded, &mut out);
    let BlobOutput::Store {
        id: begin_id,
        op: BlobOp::Begin,
    } = out.remove(0)
    else {
        panic!("expected Begin");
    };
    copier.store_done(2, begin_id, BlobDone::Begun(BlobWriteId(1)), &mut out);
    let write_data = out
        .into_iter()
        .find_map(|o| match o {
            BlobOutput::Store {
                op: BlobOp::Write { data, .. },
                ..
            } => Some(data),
            _ => None,
        })
        .expect("expected Write op");
    assert_eq!(&write_data[..], &payload[..]);
    assert_eq!(
        write_data.as_ptr() as usize,
        expected_ptr,
        "BlobCopier must forward decoded chunk Bytes into BlobOp::Write without copying"
    );
}

fn run_chaos_seed(seed: u64) -> Vec<Event> {
    let n_nodes: u16 = if seed.is_multiple_of(8) { 5 } else { 3 };
    let members = BlobMembers::group(n_nodes).unwrap();
    let mut rng = Rng::new(seed ^ 0x517c_c1b7_2722_0a95);
    let configs: Vec<BlobConfig> = (0..n_nodes)
        .map(|r| {
            let mut c =
                BlobConfig::new(19, r, seed.wrapping_mul(31).wrapping_add(u64::from(r) + 1));
            c.chunk = 64 + (rng.below(3) as usize) * 32; // mixed chunk sizes 64/96/128
            c.window = 2 + (rng.below(3) as usize); // 2..=4
            c.incoming = 2 + (rng.below(3) as usize); // 2..=4
            c.names_page = 4;
            c.taking = 12;
            c.serving = 16;
            c.retry = 40_000_000;
            c.pause = 160_000_000;
            c.offer_timeout = 1_200_000_000;
            c.load_timeout = 800_000_000;
            c
        })
        .collect();
    let mut sim = SimCluster::new_with_configs(0, &members, configs, BTreeMap::new(), seed);
    sim.faults = Faults {
        drop_pct: rng.range(5, 22),
        dup_pct: rng.range(0, 15),
        corrupt_chunk_pct: rng.range(0, 8),
        min_delay: 1_000_000,
        // Deliberately cross `retry` (40ms) on some seeds to test RTT > retry liveness.
        max_delay: if seed.is_multiple_of(5) {
            65_000_000
        } else {
            25_000_000
        },
        async_store: seed.is_multiple_of(3),
        check_versions: false,
    };

    let mut offered_meta: BTreeMap<(u16, u64), (BlobRef, Vec<u8>, u64)> = BTreeMap::new();
    let mut held_blobs: BTreeMap<Key, (BlobRef, Vec<u8>, u64)> = BTreeMap::new();
    let mut next_load_id = 1u64;
    let mut checked_events = 0usize;
    let mut restart_seq = 1u64;

    for round in 0..16u64 {
        let uploader = rng.below(u64::from(n_nodes)) as u16;
        let len = if round == 0 {
            0
        } else {
            rng.range(1, 520) as usize
        };
        let bytes = pattern_bytes(seed.wrapping_mul(1000) + round, len);
        let expires = if rng.chance(1, 2) {
            0
        } else {
            1_000_000 + round * 1_000
        };
        let oid = round + 1;
        if let Ok((blob, _)) = sim.offer(uploader, oid, &bytes, expires) {
            offered_meta.insert((uploader, oid), (blob, bytes, expires));
        }

        // Occasionally issue a client load for an unknown blob.
        if rng.chance(1, 4) {
            let reader = rng.below(u64::from(n_nodes)) as u16;
            let (ghost, _) = make_blob(&round.to_le_bytes());
            let _ = sim.load(reader, next_load_id, ghost);
            next_load_id += 1;
        }

        // Occasionally partition one link or crash one node (at most f).
        if rng.chance(1, 3) {
            let a = rng.below(u64::from(n_nodes)) as u16;
            let b = (a + 1) % n_nodes;
            if rng.chance(1, 2) {
                sim.cut_both_ways(a, b);
            } else {
                sim.heal_both_ways(a, b);
            }
        }
        if round == 7 {
            let victim = rng.below(u64::from(n_nodes)) as u16;
            restart_seq += 1;
            let was_whole = sim.node(victim).copier.is_whole();
            sim.crash_and_restart(
                victim,
                false,
                if was_whole {
                    BlobStart::Whole
                } else {
                    BlobStart::NotWhole { pins: vec![] }
                },
                seed.wrapping_add(restart_seq * 997),
            );
        }

        sim.run_for(120_000_000);

        // Immediately verify upload quorum on every newly emitted Held event,
        // and issue an immediate post-Held `want` on another replica (even
        // during partitions) to stress stale absence-vote safety.
        let mut newly_held = Vec::new();
        for ev in &sim.events[checked_events..] {
            match *ev {
                Event::Held { node, id, blob, .. } => {
                    let (exp_blob, data, req_exp) = offered_meta
                        .get(&(node, id))
                        .expect("Held matches known offer");
                    assert_eq!(*exp_blob, blob);
                    assert!(
                        members
                            .has_quorum(|(r, _)| sim.node(r).store.holds_covering(blob, *req_exp)),
                        "seed {seed}: Held emitted without durable quorum for {blob}"
                    );
                    let k = Key::from(blob);
                    held_blobs
                        .entry(k)
                        .and_modify(|(_, _, e)| *e = merge_expiry(*e, *req_exp))
                        .or_insert((blob, data.clone(), *req_exp));
                    newly_held.push((node, blob));
                }
                Event::Absent { node, blob } => {
                    assert!(
                        !held_blobs.contains_key(&Key::from(blob)),
                        "seed {seed}: node {node} declared already-Held blob {blob} Absent mid-chaos"
                    );
                }
                _ => {}
            }
        }
        checked_events = sim.events.len();
        for (uploader, blob) in newly_held {
            let watcher = (uploader + 1) % n_nodes;
            let _ = sim.want(watcher, blob);
        }
    }

    // Heal network, wipe 1 replica (within fault model f >= 1) and run R3 name-list sync.
    sim.heal_all();
    sim.faults.drop_pct = 10;
    sim.faults.dup_pct = 5;
    sim.faults.corrupt_chunk_pct = 3;
    sim.faults.max_delay = 15_000_000;
    sim.run_for(600_000_000);
    for ev in &sim.events[checked_events..] {
        if let Event::Held { node, id, blob, .. } = *ev {
            let (_, data, req_exp) = &offered_meta[&(node, id)];
            assert!(members.has_quorum(|(r, _)| sim.node(r).store.holds_covering(blob, *req_exp)));
            held_blobs
                .entry(Key::from(blob))
                .and_modify(|(_, _, e)| *e = merge_expiry(*e, *req_exp))
                .or_insert((blob, data.clone(), *req_exp));
        }
    }
    checked_events = sim.events.len();

    let wiped = (seed % u64::from(n_nodes)) as u16;
    for r in 0..n_nodes {
        sim.node_mut(r).copier.set_pin(0, 10).unwrap();
    }
    sim.crash_and_restart(
        wiped,
        true,
        BlobStart::NotWhole {
            pins: vec![(0, 10)],
        },
        seed.wrapping_add(77_777),
    );
    sim.run_for(4_000_000_000);
    assert!(
        sim.node(wiped).copier.is_whole(),
        "seed {seed}: wiped node {wiped} failed to finish name-list sync (pending={})",
        sim.node(wiped).copier.sync_pending()
    );

    // Every previously Held blob must fetch intact on EVERY whole replica and NEVER report Absent.
    for &(blob, _, _) in held_blobs.values() {
        for r in 0..n_nodes {
            sim.want(r, blob).unwrap();
        }
    }
    sim.run_for(3_000_000_000);
    for ev in &sim.events[checked_events..] {
        if let Event::Absent { node, blob } = ev {
            assert!(
                !held_blobs.contains_key(&Key::from(*blob)),
                "seed {seed}: node {node} declared Held blob {blob} Absent"
            );
        }
    }
    for (blob, data, _) in held_blobs.values() {
        for r in 0..n_nodes {
            assert_eq!(
                sim.node(r).store.get_bytes(*blob),
                Some(&data[..]),
                "seed {seed}: node {r} missing Held blob {blob}"
            );
            assert!(sim.node(r).store.in_progress.is_empty());
        }
    }
    for r in 0..n_nodes {
        let n = sim.node(r);
        let cfg = n.copier.config();
        assert!(n.peak_active <= cfg.incoming);
        assert!(n.peak_in_flight_chunks <= cfg.incoming * cfg.window);
        assert!(n.peak_taking <= cfg.taking);
        assert!(n.peak_serving <= cfg.serving);
        assert!(n.peak_sync <= cfg.taking);
    }
    sim.events
}

#[test]
fn seeded_chaos_64_seeds_preserves_durability_bounds_and_determinism() {
    for seed in 0..64u64 {
        let transcript = run_chaos_seed(seed);
        if seed < 4 {
            assert_eq!(
                transcript,
                run_chaos_seed(seed),
                "seed {seed}: replay must be deterministic"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Regression tests for safety, async store races, slowloris, and edge bugs
// ---------------------------------------------------------------------------

#[test]
fn stale_none_vote_never_falsely_marks_newly_held_blob_absent() {
    // Scenario: whole node 0 sends Want(X) for load 1 BEFORE X is uploaded.
    // X is then uploaded to {1, 2} (quorum Held). Node 0 receives `want(X)` and
    // `load(2, X)`. Then peer 1's delayed `None` from load 1's older `Want`
    // arrives: load 1 may conclude NotFound, while `want(X)` and `load(2, X)`
    // MUST NOT conclude Absent/NotFound and MUST fetch X from peer 1!
    let mut cfg = BlobConfig::new(1, 0, 77);
    cfg.chunk = 128;
    cfg.retry = 50_000_000;
    cfg.pause = 200_000_000;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let payload = pattern_bytes(301, 100);
    let (blob, sha) = make_blob(&payload);
    let mut out = Vec::new();

    // Load 1 issued before upload.
    copier.load(0, 1, blob, &mut out).unwrap();
    let BlobOutput::Store { id: stat1, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(1, stat1, BlobDone::Stat(None), &mut out);
    let (peer1, old_ask) = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to, message } => Some((*to, message.ask)),
            _ => None,
        })
        .unwrap();
    assert_eq!(peer1, 1);

    // Now suppose X reached quorum on {1, 2}, and caller calls want(X) + load(2, X).
    out.clear();
    copier.want(10, blob, &mut out).unwrap();
    let BlobOutput::Store { id: stat2, .. } = out.remove(0) else {
        panic!("expected fresh Stat for want");
    };
    copier.load(11, 2, blob, &mut out).unwrap();
    // Fresh Stat completes while load 2 triggered needs_restat.
    copier.store_done(12, stat2, BlobDone::Stat(None), &mut out);
    if let Some(stat3) = out.iter().find_map(|o| match o {
        BlobOutput::Store {
            id,
            op: BlobOp::Stat { .. },
        } => Some(*id),
        _ => None,
    }) {
        out.clear();
        copier.store_done(13, stat3, BlobDone::Stat(None), &mut out);
    }

    // Delayed `BlobBody::None` replying to `old_ask` (issued BEFORE want & load 2) arrives!
    out.clear();
    copier.receive(
        15,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: old_ask,
            body: BlobBody::None { blob },
        },
        &mut out,
    );
    // Load 1 (started before old_ask) completes NotFound.
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::LoadFailed { id: 1, refusal, .. } if refusal.code == RefusalCode::NotFound
    )));
    // Neither `want` nor `load 2` may be marked Absent/NotFound!
    assert!(!out.iter().any(|o| matches!(o, BlobOutput::Absent { .. })));
    assert!(
        !out.iter()
            .any(|o| matches!(o, BlobOutput::LoadFailed { id: 2, .. }))
    );
    assert_eq!(copier.open_wants(), 1);
    assert_eq!(copier.open_loads(), 1);

    // Even if peer 2 is cut and replies nothing, peer 1 is NOT skipped because its
    // `None` vote predates want & load 2; after peer 2 times out, node 0 re-asks peer 1.
    let mut fresh_ask_to_1 = out.iter().find_map(|o| match o {
        BlobOutput::Send {
            to: 1,
            message:
                BlobMessage {
                    ask,
                    body: BlobBody::Want { .. },
                    ..
                },
        } => Some(*ask),
        _ => None,
    });
    if fresh_ask_to_1.is_none() {
        out.clear();
        copier.tick(100_000_000, &mut out);
        fresh_ask_to_1 = out.iter().find_map(|o| match o {
            BlobOutput::Send {
                to: 1,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { .. },
                        ..
                    },
            } => Some(*ask),
            _ => None,
        });
    }
    let ask_new = fresh_ask_to_1.expect("peer 1 must be re-asked for newer waiters");
    assert_ne!(ask_new, old_ask);

    // Peer 1 delivers the newly uploaded body -> both want and load 2 succeed!
    let mut store = SimBlobStore::new_shared();
    out.clear();
    copier.receive(
        101_000_000,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask_new,
            body: BlobBody::Chunk {
                blob,
                sha256: sha,
                expires: 0,
                offset: 0,
                crc: crc32c(&payload),
                chunk: Bytes::from(payload.clone()),
            },
        },
        &mut out,
    );
    let mut fetched = false;
    let mut load2_ready = false;
    let mut q = VecDeque::from(out);
    while let Some(o) = q.pop_front() {
        match o {
            BlobOutput::Store { id, op } => {
                let d = store.exec(op);
                let mut next = Vec::new();
                copier.store_done(102_000_000, id, d, &mut next);
                q.extend(next);
            }
            BlobOutput::Fetched { blob: b, .. } if b == blob => fetched = true,
            BlobOutput::LoadReady { id: 2, blob: b, .. } if b == blob => load2_ready = true,
            _ => {}
        }
    }
    assert!(fetched && load2_ready);
    assert_eq!(store.get_bytes(blob), Some(&payload[..]));
}

#[test]
fn whole_gen_prevents_stale_async_none_names_and_local_stat_across_aba() {
    let cfg = BlobConfig::new(1, 0, 19);
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let (blob, _) = make_blob(b"aba body");
    let mut out = Vec::new();

    // While Whole (gen 1), issue ServeChunk, ServeEnd, ServeNames, and TaskStat.
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 10,
            body: BlobBody::Want { blob, offset: 0 },
        },
        &mut out,
    );
    let BlobOutput::Store { id: chunk_op, .. } = out.remove(0) else {
        panic!("expected ReadRaw");
    };
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 11,
            body: BlobBody::Want {
                blob,
                offset: blob.len,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: end_op, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 12,
            body: BlobBody::List {
                after: None,
                max: 8,
                pins: vec![],
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: names_op, .. } = out.remove(0) else {
        panic!("expected Names");
    };
    copier.want(0, blob, &mut out).unwrap();
    let BlobOutput::Store { id: want_stat, .. } = out.remove(0) else {
        panic!("expected TaskStat");
    };

    // Transition Whole (1) -> NotWhole (2) -> Whole (3) before any op returns!
    copier.enter_not_whole(1, vec![], &mut out).unwrap();
    let list_asks: Vec<(u16, u64)> = out
        .drain(..)
        .filter_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::List { .. },
                        ..
                    },
            } => Some((to, ask)),
            _ => None,
        })
        .collect();
    assert_eq!(list_asks.len(), 2);
    for (peer, ask) in list_asks {
        copier.receive(
            2,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: peer,
                epoch: 0,
                stint: 0,
                view: 0,
                ask,
                body: BlobBody::Names {
                    covers: true,
                    end: true,
                    entries: vec![],
                },
            },
            &mut out,
        );
    }
    assert!(copier.is_whole());
    out.clear();

    // Complete stale gen-1 ServeChunk(None) and ServeEnd(None): must NOT emit BlobNone!
    copier.store_done(3, chunk_op, BlobDone::ReadRaw(None), &mut out);
    copier.store_done(3, end_op, BlobDone::Stat(None), &mut out);
    assert!(
        out.is_empty(),
        "stale ServeChunk/ServeEnd must not send BlobNone"
    );

    // Complete stale gen-1 ServeNames: must reply covers = false!
    copier.store_done(
        3,
        names_op,
        BlobDone::Names {
            entries: vec![],
            end: true,
        },
        &mut out,
    );
    assert!(matches!(
        out.as_slice(),
        [BlobOutput::Send {
            to: 1,
            message: BlobMessage {
                ask: 12,
                body: BlobBody::Names { covers: false, .. },
                ..
            }
        }]
    ));

    // Complete stale gen-1 TaskStat(None): triggers a fresh re-stat in gen 3 rather
    // than trusting the gen-1 absence vote.
    out.clear();
    copier.store_done(4, want_stat, BlobDone::Stat(None), &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::Store { op: BlobOp::Stat { blob: b }, .. } if *b == blob
        )),
        "stale TaskStat across whole_gen change must re-stat"
    );
}

#[test]
fn stale_offer_stat_and_task_stat_ignored_and_offer_stat_completes_waiters() {
    let mut cfg = BlobConfig::new(1, 0, 29);
    cfg.retry = 50_000_000;
    cfg.pause = 100_000_000;
    cfg.offer_timeout = 200_000_000;
    cfg.load_timeout = 200_000_000;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let (blob, sha) = make_blob(b"versioned stat");
    let mut out = Vec::new();

    // Start offer id=1, let it time out while its OfferStat is still in flight, then reuse id=1.
    copier.offer(0, 1, blob, sha, 0, &mut out).unwrap();
    let BlobOutput::Store {
        id: old_offer_op, ..
    } = out.remove(0)
    else {
        panic!("expected Stat");
    };
    copier.tick(250_000_000, &mut out);
    assert!(matches!(
        out.as_slice(),
        [BlobOutput::TimedOut { id: 1, .. }]
    ));
    out.clear();
    copier
        .offer(260_000_000, 1, blob, sha, 0, &mut out)
        .unwrap();
    let BlobOutput::Store {
        id: new_offer_op, ..
    } = out.remove(0)
    else {
        panic!("expected Stat");
    };
    assert_ne!(old_offer_op, new_offer_op);

    // Late failure-free Stat(None) for the OLD offer must NOT cancel the NEW offer id=1.
    copier.store_done(261_000_000, old_offer_op, BlobDone::Stat(None), &mut out);
    assert!(out.is_empty());
    assert_eq!(copier.open_offers(), 1);

    // Start a concurrent load on `blob`; confirming `new_offer_op` completes the load immediately!
    copier.load(262_000_000, 7, blob, &mut out).unwrap();
    let BlobOutput::Store {
        id: old_load_op, ..
    } = out.remove(0)
    else {
        panic!("expected TaskStat");
    };
    copier.store_done(
        263_000_000,
        new_offer_op,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 0,
        })),
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::LoadReady { id: 7, blob: b, expires: 0 } if *b == blob
    )));
    assert_eq!(copier.open_loads(), 0);

    // Now register a brand-new load 8 for the same `blob`; completing the stale `old_load_op`
    // must NOT affect load 8 or bump anomalies!
    out.clear();
    copier.load(270_000_000, 8, blob, &mut out).unwrap();
    let BlobOutput::Store {
        id: new_load_op, ..
    } = out.remove(0)
    else {
        panic!("expected TaskStat");
    };
    assert_ne!(old_load_op, new_load_op);
    copier.store_done(
        271_000_000,
        old_load_op,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 0,
        })),
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(copier.open_loads(), 1);
    assert_eq!(copier.counters().anomalies, 0);
}

#[test]
fn slowloris_one_byte_want_and_chunk_do_not_stretch_deadlines() {
    // 1) Sender side: 1-byte Want offsets (0, 1, 2, 3, ...) within one chunk do NOT stretch
    //    `offer_timeout` past `offer_timeout` from offset 0.
    let mut cfg = BlobConfig::new(1, 0, 5);
    cfg.chunk = 256;
    cfg.retry = 50_000_000;
    cfg.pause = 100_000_000;
    cfg.offer_timeout = 200_000_000;
    cfg.load_timeout = 200_000_000;
    let mut copier = BlobCopier::new(
        cfg.clone(),
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut store = SimBlobStore::new_shared();
    let data = pattern_bytes(401, 512);
    let (blob, sha) = store.put(&data, 0);
    let mut out = Vec::new();
    copier.offer(0, 1, blob, sha, 0, &mut out).unwrap();
    let BlobOutput::Store { id, op } = out.remove(0) else {
        panic!("expected Stat");
    };
    let done = store.exec(op);
    copier.store_done(0, id, done, &mut out);

    let mut timed_out = false;
    for step in 0..8u64 {
        let now = step * 50_000_000;
        out.clear();
        copier.receive(
            now,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: step + 1,
                body: BlobBody::Want { blob, offset: step },
            },
            &mut out,
        );
        for item in std::mem::take(&mut out) {
            if let BlobOutput::Store { id, op } = item {
                let d = store.exec(op);
                copier.store_done(now, id, d, &mut out);
            }
        }
        out.clear();
        copier.tick(now, &mut out);
        if out
            .iter()
            .any(|o| matches!(o, BlobOutput::TimedOut { id: 1, .. }))
        {
            timed_out = true;
            assert_eq!(
                now, 200_000_000,
                "sub-chunk offsets must not extend deadline"
            );
            break;
        }
    }
    assert!(timed_out);

    // Repeated EOF probes (offset == blob.len) extend at most once.
    out.clear();
    copier
        .offer(1_000_000_000, 2, blob, sha, 0, &mut out)
        .unwrap();
    let BlobOutput::Store { id, op } = out.remove(0) else {
        panic!("expected Stat");
    };
    let done = store.exec(op);
    copier.store_done(1_000_000_000, id, done, &mut out);
    let mut probe_timed_out = false;
    for step in 1..=10u64 {
        let now = 1_000_000_000 + step * 50_000_000;
        out.clear();
        copier.receive(
            now,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask: 100 + step,
                body: BlobBody::Want {
                    blob,
                    offset: blob.len,
                },
            },
            &mut out,
        );
        for item in std::mem::take(&mut out) {
            if let BlobOutput::Store { id, op } = item {
                let d = store.exec(op);
                copier.store_done(now, id, d, &mut out);
            }
        }
        out.clear();
        copier.tick(now, &mut out);
        if out
            .iter()
            .any(|o| matches!(o, BlobOutput::TimedOut { id: 2, .. }))
        {
            probe_timed_out = true;
            break;
        }
    }
    assert!(probe_timed_out);

    // 2) Receiver side: 1-byte valid-CRC non-EOF Chunk is rejected (`bad_chunks`),
    //    does NOT extend `load_timeout`, and production floor is 4096 bytes.
    assert_eq!(
        BlobCopier::new(
            BlobConfig::new(1, 0, 1),
            0,
            BlobMembers::group(3).unwrap(),
            BlobStart::Whole
        )
        .unwrap()
        .min_non_eof_chunk(),
        BlobCopier::MIN_NON_EOF_CHUNK
    );
    let mut rx = BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    assert_eq!(rx.min_non_eof_chunk(), 64);
    out.clear();
    rx.load(0, 1, blob, &mut out).unwrap();
    let BlobOutput::Store { id, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    rx.store_done(0, id, BlobDone::Stat(None), &mut out);
    let (peer, ask) = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { offset: 0, .. },
                        ..
                    },
            } => Some((*to, *ask)),
            _ => None,
        })
        .unwrap();
    let tiny = Bytes::copy_from_slice(&data[..1]);
    out.clear();
    rx.receive(
        150_000_000,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: peer,
            epoch: 0,
            stint: 0,
            view: 0,
            ask,
            body: BlobBody::Chunk {
                blob,
                sha256: sha,
                expires: 0,
                offset: 0,
                crc: crc32c(&tiny),
                chunk: tiny,
            },
        },
        &mut out,
    );
    assert_eq!(rx.counters().bad_chunks, 1);
    // Load still expires at t = 200ms (was NOT extended by the 1-byte chunk at t = 150ms!).
    out.clear();
    rx.tick(200_000_000, &mut out);
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::LoadFailed { id: 1, refusal, .. } if refusal.code == RefusalCode::Overloaded
    )));
}

#[test]
fn poisoned_have_sha256_recomputed_on_expiry_and_rotated_on_conflict() {
    let mut cfg = BlobConfig::new(1, 0, 15);
    cfg.chunk = 128;
    cfg.retry = 50_000_000;
    cfg.pause = 100_000_000;
    cfg.offer_timeout = 200_000_000;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut store = SimBlobStore::new_shared();
    let data = pattern_bytes(501, 200);
    let (blob, real_sha) = make_blob(&data);
    let mut bad_sha = real_sha;
    bad_sha[0] ^= 0xff;
    let mut out = Vec::new();

    // Peer 1 sends poisoned Have at t = 0 (expires 200ms); peer 2 sends honest Have at t = 150ms (expires 350ms).
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: bad_sha,
                expires: 0,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id, .. } = out.remove(0) else {
        panic!("expected HaveStat");
    };
    copier.store_done(0, id, BlobDone::Stat(None), &mut out);
    out.clear();
    copier.receive(
        150_000_000,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 2,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 2,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: real_sha,
                expires: 0,
            },
        },
        &mut out,
    );

    // At t = 210ms, peer 1's poisoned OfferReply expires; peer 2's honest OfferReply stays.
    // Peer 2's honest chunks trigger conflict reset and complete using rotated `real_sha`.
    let mut sim_peer2 = SimBlobStore::new_shared();
    sim_peer2.put(&data, 0);
    let mut held_to_2 = false;
    for step in 0..10u64 {
        let now = 210_000_000 + step * 20_000_000;
        let mut step_out = Vec::new();
        copier.tick(now, &mut step_out);
        let mut q = VecDeque::from(step_out);
        while let Some(o) = q.pop_front() {
            match o {
                BlobOutput::Store { id, op } => {
                    let d = store.exec(op);
                    let mut next = Vec::new();
                    copier.store_done(now, id, d, &mut next);
                    q.extend(next);
                }
                BlobOutput::Send {
                    to: 2,
                    message:
                        BlobMessage {
                            ask,
                            body: BlobBody::Want { blob: b, offset },
                            ..
                        },
                } => {
                    let len = (b.len - offset).min(128) as usize;
                    if let BlobDone::ReadRaw(Some(read)) = sim_peer2.exec(BlobOp::ReadRaw {
                        blob: b,
                        offset,
                        len,
                    }) {
                        let mut next = Vec::new();
                        copier.receive(
                            now,
                            BlobMessage {
                                cluster_id: 1,
                                partition: 0,
                                from: 2,
                                epoch: 0,
                                stint: 0,
                                view: 0,
                                ask,
                                body: BlobBody::Chunk {
                                    blob: b,
                                    sha256: read.stat.sha256,
                                    expires: read.stat.expires,
                                    offset,
                                    crc: crc32c(&read.data),
                                    chunk: read.data,
                                },
                            },
                            &mut next,
                        );
                        q.extend(next);
                    }
                }
                BlobOutput::Send {
                    to: 2,
                    message:
                        BlobMessage {
                            ask: 2,
                            body: BlobBody::Held { blob: b, .. },
                            ..
                        },
                } if b == blob => {
                    held_to_2 = true;
                }
                _ => {}
            }
        }
        if held_to_2 {
            break;
        }
    }
    assert!(
        held_to_2,
        "honest peer 2 offer must complete after poisoned peer 1 expires"
    );
    assert_eq!(store.get_bytes(blob), Some(&data[..]));
}

#[test]
fn seven_node_default_config_sync_releases_stalled_list_reservations() {
    // 7-node group with default `taking = 512`, `names_page = 256` (quorum = 4 others).
    // Initially peers 3..=6 are behind on pins (reply covers = false -> pause cooldown),
    // while dead peers 1 and 2 get `max = 256` each (`sync.reserved == 512 == taking`)!
    // Once peers 3..=6 catch up, dead peers 1 and 2 MUST release their stalled
    // reservations at `pause` backoff so node 0 finishes syncing from peers 3..=6.
    let members = BlobMembers::group(7).unwrap();
    let configs: Vec<BlobConfig> = (0..7)
        .map(|r| BlobConfig::new(77, r, u64::from(r) + 1))
        .collect();
    assert_eq!(configs[0].taking, 512);
    assert_eq!(configs[0].names_page, 256);
    let mut starts = BTreeMap::new();
    starts.insert(
        0,
        BlobStart::NotWhole {
            pins: vec![(0, 10)],
        },
    );
    let mut sim = SimCluster::new_with_configs(0, &members, configs, starts, 707);

    let data = pattern_bytes(707, 100);
    let (blob, _) = make_blob(&data);
    for r in 3..7u16 {
        sim.node_mut(r).store.put(&data, 0);
        // Peers 3..=6 initially behind on pins so they reply covers = false.
        sim.node_mut(r).copier.set_pin(0, 1).unwrap();
    }
    // Peers 1 and 2 are dead (cut off silently).
    sim.cut_both_ways(0, 1);
    sim.cut_both_ways(0, 2);
    // First wave polls all 6 peers; peers 3..=6 reply covers = false (pause 1s).
    sim.run_for(50_000_000);
    // Now force peers 1 and 2 to hold the full 512 reservation by advancing node 0's
    // next scenario: restart node 0 while peers 3..=6 remain behind for wave 1, wait,
    // verify the tight `taking = 512` saturation directly with `names_page = 256`:
    sim.crash_and_restart(
        0,
        true,
        BlobStart::NotWhole {
            pins: vec![(0, 10)],
        },
        808,
    );
    // Cut 3..=6 momentarily? No, with 3..=6 behind they immediately release their reservations,
    // wait: restart with peers 1..=2 alive-for-a-tick then dead -> simply run 1 step where
    // 3..=6 reply covers = false, then let 1 and 2 get polled alone via direct unit step!
    let mut c0 = BlobCopier::new(
        BlobConfig::new(77, 0, 909),
        0,
        BlobMembers::group(7).unwrap(),
        BlobStart::NotWhole {
            pins: vec![(0, 10)],
        },
    )
    .unwrap();
    let mut out = Vec::new();
    // Temporarily start with only [0, 1, 2] so peers 1 and 2 grab 256 + 256 = 512!
    c0.set_members(0, BlobMembers::group(3).unwrap(), &mut out)
        .unwrap();
    let reserved_sum: u32 = out
        .iter()
        .filter_map(|o| match o {
            BlobOutput::Send {
                message:
                    BlobMessage {
                        body: BlobBody::List { max, .. },
                        ..
                    },
                ..
            } => Some(*max),
            _ => None,
        })
        .sum();
    assert_eq!(
        reserved_sum, 512,
        "peers 1 and 2 hold full taking=512 reservation"
    );

    // Expand to all 7 nodes; peers 3..=6 cannot be polled yet because reserved == 512.
    out.clear();
    c0.set_members(1, BlobMembers::group(7).unwrap(), &mut out)
        .unwrap();
    assert!(out.is_empty(), "avail is 0 while peers 1 and 2 hold 512");

    // Drive ticks past exponential backoff to `pause` (1s): peers 1 and 2 stay silent,
    // release their reservations, and peers 3..=6 receive List and complete sync!
    let mut now = 0u64;
    for _ in 0..40 {
        now += 100_000_000;
        out.clear();
        c0.tick(now, &mut out);
        let list_msgs: Vec<(u16, u64)> = out
            .iter()
            .filter_map(|o| match o {
                BlobOutput::Send {
                    to,
                    message:
                        BlobMessage {
                            ask,
                            body: BlobBody::List { .. },
                            ..
                        },
                } if *to >= 3 => Some((*to, *ask)),
                _ => None,
            })
            .collect();
        for (peer, ask) in list_msgs {
            let mut reply_out = Vec::new();
            c0.receive(
                now,
                BlobMessage {
                    cluster_id: 77,
                    partition: 0,
                    from: peer,
                    epoch: 0,
                    stint: 0,
                    view: 0,
                    ask,
                    body: BlobBody::Names {
                        covers: true,
                        end: true,
                        entries: vec![],
                    },
                },
                &mut reply_out,
            );
        }
        if c0.is_whole() {
            break;
        }
    }
    assert!(
        c0.is_whole(),
        "stalled reservations must be released to healthy peers"
    );

    // Also finish the 7-node simulated cluster once peers 3..=6 catch up on pins.
    for r in 3..7u16 {
        sim.node_mut(r).copier.set_pin(0, 10).unwrap();
    }
    sim.run_for(5_000_000_000);
    assert!(sim.node(0).copier.is_whole());
    assert_eq!(sim.node(0).store.get_bytes(blob), Some(&data[..]));
}

#[test]
fn not_whole_to_whole_re_stats_active_transfer_past_idle_without_hang() {
    let mut cfg = BlobConfig::new(1, 0, 51);
    cfg.chunk = 64;
    let mut copier = BlobCopier::new(
        cfg,
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::NotWhole { pins: vec![] },
    )
    .unwrap();
    let data = pattern_bytes(601, 256);
    let (blob, sha) = make_blob(&data);
    let mut out = Vec::new();

    // Start want while not-whole, complete initial Stat(None).
    copier.want(0, blob, &mut out).unwrap();
    let BlobOutput::Store { id: st0, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    copier.store_done(1, st0, BlobDone::Stat(None), &mut out);
    let (first_peer, ask0) = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { offset: 0, .. },
                        ..
                    },
            } => Some((*to, *ask)),
            _ => None,
        })
        .unwrap();
    assert_eq!(first_peer, 1);

    // Peer 1 delivers chunk 0 -> transfer advances PAST Idle into WriteState::Ready!
    let c0 = Bytes::copy_from_slice(&data[..64]);
    out.clear();
    copier.receive(
        2,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask0,
            body: BlobBody::Chunk {
                blob,
                sha256: sha,
                expires: 0,
                offset: 0,
                crc: crc32c(&c0),
                chunk: c0,
            },
        },
        &mut out,
    );
    let BlobOutput::Store {
        id: begin_op,
        op: BlobOp::Begin,
    } = out.remove(0)
    else {
        panic!("expected Begin");
    };
    copier.store_done(3, begin_op, BlobDone::Begun(BlobWriteId(1)), &mut out);
    let BlobOutput::Store {
        id: write_op,
        op: BlobOp::Write { .. },
    } = out.remove(0)
    else {
        panic!("expected Write");
    };
    copier.store_done(4, write_op, BlobDone::Done, &mut out);

    // Peer 1 now stalls; after retry, offset 64 switches to peer 2 which answers BlobNone.
    out.clear();
    copier.tick(200_000_000, &mut out);
    let ask_to_2 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to: 2,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { .. },
                        ..
                    },
            } => Some(*ask),
            _ => None,
        })
        .unwrap();
    let list_asks: Vec<(u16, u64)> = out
        .iter()
        .filter_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::List { .. },
                        ..
                    },
            } => Some((*to, *ask)),
            _ => None,
        })
        .collect();
    out.clear();
    copier.receive(
        201_000_000,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 2,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask_to_2,
            body: BlobBody::None { blob },
        },
        &mut out,
    );
    assert_eq!(copier.open_wants(), 1, "still not whole, only 1 vote");

    // Finish R3 sync -> transitions to Whole while transfer is STILL past Idle!
    out.clear();
    for (peer, ask) in list_asks {
        copier.receive(
            202_000_000,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: peer,
                epoch: 0,
                stint: 0,
                view: 0,
                ask,
                body: BlobBody::Names {
                    covers: true,
                    end: true,
                    entries: vec![],
                },
            },
            &mut out,
        );
    }
    assert!(copier.is_whole());
    let restat_op = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Store {
                id,
                op: BlobOp::Stat { blob: b },
            } if *b == blob => Some(*id),
            _ => None,
        })
        .expect("active transfer past Idle MUST still be re-stated on NotWhole -> Whole");

    // Complete fresh whole Stat(None): {0, 2} = 2 whole -> Absent + Abort of open write!
    out.clear();
    copier.store_done(203_000_000, restat_op, BlobDone::Stat(None), &mut out);
    assert!(out.contains(&BlobOutput::Absent { blob }));
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::Store {
            op: BlobOp::Abort { id: BlobWriteId(1) },
            ..
        }
    )));
    assert_eq!(copier.open_wants(), 0);
}

#[test]
fn present_needs_upgrade_never_short_circuits_after_local_sweep() {
    let mut cfg = BlobConfig::new(1, 0, 63);
    cfg.chunk = 128;
    let mut copier = BlobCopier::new(
        cfg,
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::NotWhole { pins: vec![] },
    )
    .unwrap();
    let data = pattern_bytes(602, 100);
    let (blob, sha) = make_blob(&data);
    let mut out = Vec::new();

    // Peer 1 offers Have(expires = 1000); local store holds staged expires = 500 -> PresentNeedsUpgrade.
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 1_000,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: hstat, .. } = out.remove(0) else {
        panic!("expected HaveStat");
    };
    copier.store_done(
        1,
        hstat,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 500,
        })),
        &mut out,
    );

    // Local staged copy is now swept! Subsequent `want` and `load` MUST emit fresh Stat
    // and MUST NOT immediately emit Fetched/LoadReady.
    out.clear();
    copier.want(10, blob, &mut out).unwrap();
    assert!(!out.iter().any(|o| matches!(o, BlobOutput::Fetched { .. })));
    let BlobOutput::Store {
        id: wstat,
        op: BlobOp::Stat { .. },
    } = out.remove(0)
    else {
        panic!("want must re-stat PresentNeedsUpgrade");
    };
    copier.load(11, 1, blob, &mut out).unwrap();
    assert!(
        !out.iter()
            .any(|o| matches!(o, BlobOutput::LoadReady { .. }))
    );

    // Also confirm `on_names` does NOT skip the blob despite prior PresentNeedsUpgrade.
    out.clear();
    copier.tick(20, &mut out);
    let list_ask_1 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to: 1,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::List { .. },
                        ..
                    },
            } => Some(*ask),
            _ => None,
        })
        .unwrap();
    out.clear();
    copier.receive(
        21,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: list_ask_1,
            body: BlobBody::Names {
                covers: true,
                end: true,
                entries: vec![BlobName { blob, expires: 200 }],
            },
        },
        &mut out,
    );
    assert_eq!(
        copier.sync_pending(),
        1,
        "on_names must NOT skip PresentNeedsUpgrade"
    );

    // Completing Stat(None) transitions cleanly without false completion.
    copier.store_done(22, wstat, BlobDone::Stat(None), &mut out);
    assert_eq!(copier.open_wants(), 1);
    assert_eq!(copier.open_loads(), 1);
}

#[test]
fn async_reordered_abort_keeps_write_concurrency_bounded_without_anomalies() {
    let mut cfg = BlobConfig::new(1, 0, 73);
    cfg.incoming = 2;
    cfg.window = 1;
    cfg.chunk = 64;
    cfg.retry = 50_000_000;
    cfg.pause = 100_000_000;
    cfg.load_timeout = 100_000_000;
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    let mut store = SimBlobStore::new_shared();
    let mut held_aborts: Vec<(BlobOpId, BlobOp)> = Vec::new();

    // Perform 20 write-open + timeout-abort cycles holding Aborts until slots fill,
    // completing Aborts in reverse order!
    let mut now = 0u64;
    for round in 0..20u64 {
        let data = pattern_bytes(800 + round, 128);
        let (blob, sha) = make_blob(&data);
        let mut out = Vec::new();
        copier.load(now, round + 1, blob, &mut out).unwrap();
        let BlobOutput::Store { id: st, op } = out.remove(0) else {
            panic!("expected Stat");
        };
        let d = store.exec(op);
        copier.store_done(now, st, d, &mut out);
        if let Some((peer, ask)) = out.iter().find_map(|o| match o {
            BlobOutput::Send { to, message } => Some((*to, message.ask)),
            _ => None,
        }) {
            let c0 = Bytes::copy_from_slice(&data[..64]);
            out.clear();
            copier.receive(
                now + 1,
                BlobMessage {
                    cluster_id: 1,
                    partition: 0,
                    from: peer,
                    epoch: 0,
                    stint: 0,
                    view: 0,
                    ask,
                    body: BlobBody::Chunk {
                        blob,
                        sha256: sha,
                        expires: 0,
                        offset: 0,
                        crc: crc32c(&c0),
                        chunk: c0,
                    },
                },
                &mut out,
            );
            let BlobOutput::Store { id: bid, op: bop } = out.remove(0) else {
                panic!("expected Begin");
            };
            let bd = store.exec(bop);
            copier.store_done(now + 2, bid, bd, &mut out);
            let BlobOutput::Store { id: wid, op: wop } = out.remove(0) else {
                panic!("expected Write");
            };
            let wd = store.exec(wop);
            copier.store_done(now + 3, wid, wd, &mut out);
        }
        // Expire the load -> emits Abort, which we HOLD back asynchronously!
        now += 150_000_000;
        out.clear();
        copier.tick(now, &mut out);
        for o in out {
            if let BlobOutput::Store {
                id,
                op: op @ BlobOp::Abort { .. },
            } = o
            {
                held_aborts.push((id, op));
            }
        }
        assert!(
            store.peak_open_writes <= 2,
            "open writes must never exceed incoming=2 while Aborts are pending"
        );
        // Once 2 aborts are pending, verify a 3rd load CANNOT start a transfer yet!
        if held_aborts.len() == 2 {
            let probe = BlobRef {
                hash: [0xee; 32],
                len: 128,
            };
            let mut pout = Vec::new();
            copier.load(now, 10_000 + round, probe, &mut pout).unwrap();
            let BlobOutput::Store { id: pst, .. } = pout.remove(0) else {
                panic!("expected Stat");
            };
            copier.store_done(now, pst, BlobDone::Stat(None), &mut pout);
            assert_eq!(
                copier.active_transfers(),
                0,
                "closing_writes held by pending Aborts must block new transfers"
            );
            // Complete held Aborts in reverse (reordered) order!
            while let Some((aid, aop)) = held_aborts.pop() {
                let ad = store.exec(aop);
                let mut aout = Vec::new();
                copier.store_done(now, aid, ad, &mut aout);
            }
            assert_eq!(copier.active_transfers(), 1);
            // Expire the probe load cleanly before next iteration.
            now += 150_000_000;
            let mut eout = Vec::new();
            copier.tick(now, &mut eout);
        }
    }
    while let Some((aid, aop)) = held_aborts.pop() {
        let ad = store.exec(aop);
        let mut aout = Vec::new();
        copier.store_done(now, aid, ad, &mut aout);
    }
    assert!(store.in_progress.is_empty());
    assert_eq!(copier.pending_ops(), 0);
    assert_eq!(copier.counters().anomalies, 0);
}

#[test]
fn have_stat_preserves_newer_reply_and_invalid_store_responses_stop_copier() {
    // 1) Delayed HaveStat preserves a newer OfferReply installed while HaveStat was in flight.
    let mut cfg = BlobConfig::new(1, 0, 85);
    cfg.chunk = 128;
    let mut copier = BlobCopier::new(
        cfg.clone(),
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let data = b"newer reply wins";
    let (blob, sha) = make_blob(data);
    let mut out = Vec::new();
    // Peer 1 sends Have(ask=10, expires=500) -> queues HaveStat.
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 10,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 500,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: hstat, .. } = out.remove(0) else {
        panic!("expected HaveStat");
    };
    // While HaveStat is in flight, want creates the task and peer 1 sends newer Have(ask=20, exp=200).
    copier.want(1, blob, &mut out).unwrap();
    let BlobOutput::Store { id: wstat, .. } = out.remove(0) else {
        panic!("expected TaskStat");
    };
    copier.receive(
        2,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 20,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 200,
            },
        },
        &mut out,
    );
    // Old HaveStat(None) returns: must keep ask=20 AND merged expires=500!
    copier.store_done(3, hstat, BlobDone::Stat(None), &mut out);
    copier.store_done(
        4,
        wstat,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 500,
        })),
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::Send {
            to: 1,
            message: BlobMessage {
                ask: 20,
                body: BlobBody::Held { expires: 500, .. },
                ..
            }
        }
    )));

    // 2) Serving Names stops copier if the store returns an empty non-final page.
    let mut c_names = BlobCopier::new(
        cfg.clone(),
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    out.clear();
    c_names.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::List {
                after: None,
                max: 8,
                pins: vec![],
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: nop, .. } = out.remove(0) else {
        panic!("expected Names");
    };
    c_names.store_done(
        1,
        nop,
        BlobDone::Names {
            entries: vec![],
            end: false,
        },
        &mut out,
    );
    assert!(c_names.is_stopped());
    assert_eq!(out, vec![BlobOutput::Stopped]);
    // enter_not_whole still validates duplicate pins even when stopped.
    assert!(
        c_names
            .enter_not_whole(2, vec![(0, 1), (0, 2)], &mut out)
            .is_err()
    );

    // 3) FinishCopy stops copier if the store reports a shorter expiry than requested.
    let mut c_fin = BlobCopier::new(
        cfg.clone(),
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let (empty, empty_sha) = make_blob(b"");
    out.clear();
    c_fin.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Have {
                scope: 0,
                blob: empty,
                sha256: empty_sha,
                expires: 1_000,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: hs, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    c_fin.store_done(1, hs, BlobDone::Stat(None), &mut out);
    let BlobOutput::Store { id: bg, .. } = out.remove(0) else {
        panic!("expected Begin");
    };
    c_fin.store_done(2, bg, BlobDone::Begun(BlobWriteId(1)), &mut out);
    let BlobOutput::Store { id: fin, .. } = out.remove(0) else {
        panic!("expected FinishCopy");
    };
    c_fin.store_done(3, fin, BlobDone::Finished { expires: 999 }, &mut out);
    assert!(c_fin.is_stopped());
    assert_eq!(out, vec![BlobOutput::Stopped]);

    // 4) Departed contributor on FinishCopy::Mismatch does not block or taint re-fetch.
    let mut c_dep =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let body = b"small body";
    let (bdep, sdep) = make_blob(body);
    out.clear();
    c_dep.want(0, bdep, &mut out).unwrap();
    let BlobOutput::Store { id: st, .. } = out.remove(0) else {
        panic!("expected Stat");
    };
    c_dep.store_done(1, st, BlobDone::Stat(None), &mut out);
    let (p1, ask1) = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to, message } => Some((*to, message.ask)),
            _ => None,
        })
        .unwrap();
    assert_eq!(p1, 1);
    let bytes = Bytes::from_static(body);
    out.clear();
    c_dep.receive(
        2,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: ask1,
            body: BlobBody::Chunk {
                blob: bdep,
                sha256: sdep,
                expires: 0,
                offset: 0,
                crc: crc32c(&bytes),
                chunk: bytes,
            },
        },
        &mut out,
    );
    let BlobOutput::Store { id: b_op, .. } = out.remove(0) else {
        panic!("expected Begin");
    };
    c_dep.store_done(3, b_op, BlobDone::Begun(BlobWriteId(1)), &mut out);
    let BlobOutput::Store { id: w_op, .. } = out.remove(0) else {
        panic!("expected Write");
    };
    c_dep.store_done(4, w_op, BlobDone::Done, &mut out);
    let BlobOutput::Store { id: f_op, .. } = out.remove(0) else {
        panic!("expected FinishCopy");
    };
    // Remove peer 1 from membership while FinishCopy is in flight, then fail with Mismatch.
    c_dep
        .set_members(5, BlobMembers::single([0, 2, 3]).unwrap(), &mut out)
        .unwrap();
    out.clear();
    c_dep.store_done(6, f_op, BlobDone::Mismatch, &mut out);
    assert_eq!(c_dep.counters().bad_bodies, 1);
    assert!(!c_dep.is_stopped());
    assert!(out.iter().any(|o| matches!(
        o,
        BlobOutput::Send { to, message: BlobMessage { body: BlobBody::Want { offset: 0, .. }, .. } }
            if *to == 2 || *to == 3
    )));
}

#[test]
fn oversized_peer_chunks_are_truncated_to_local_chunk_bound_and_copy_intact() {
    let mut cfg = BlobConfig::new(1, 0, 101);
    cfg.max_frame = 4 << 20;
    cfg.chunk = 64 << 10;
    cfg.window = 4;
    let bound = cfg.window * cfg.chunk; // 256 KiB
    let mut copier = BlobCopier::new(
        cfg.clone(),
        0,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let body = pattern_bytes(11, 1_500_000);
    let (blob, sha) = make_blob(&body);
    let mut out = Vec::new();

    // Peer 1 offers the blob; local store reports absent.
    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 1_000,
            },
        },
        &mut out,
    );
    let BlobOutput::Store {
        id: hstat,
        op: BlobOp::Stat { .. },
    } = out.remove(0)
    else {
        panic!("expected HaveStat");
    };
    copier.store_done(1, hstat, BlobDone::Stat(None), &mut out);

    // Collect all 4 Wants and answer them with oversized 512 KiB chunks (8x
    // local chunk size, still well within max_frame = 4 MiB) while holding the
    // lazily-emitted BlobOp::Begin uncompleted.
    let wants: Vec<(u64, u64)> = out
        .iter()
        .filter_map(|o| match o {
            BlobOutput::Send {
                to: 1,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { offset, .. },
                        ..
                    },
            } => Some((*ask, *offset)),
            _ => None,
        })
        .collect();
    assert_eq!(wants.len(), 4);
    assert_eq!(
        wants.iter().map(|&(_, off)| off).collect::<Vec<_>>(),
        vec![0, 65_536, 131_072, 196_608]
    );

    let oversize = 512 << 10;
    let mut orig_ranges = Vec::new();
    out.clear();
    for (ask, offset) in wants {
        let start = offset as usize;
        let big = Bytes::copy_from_slice(&body[start..start + oversize]);
        orig_ranges.push((big.as_ptr() as usize, big.as_ptr() as usize + big.len()));
        copier.receive(
            2,
            BlobMessage {
                cluster_id: 1,
                partition: 0,
                from: 1,
                epoch: 0,
                stint: 0,
                view: 0,
                ask,
                body: BlobBody::Chunk {
                    blob,
                    sha256: sha,
                    expires: 1_000,
                    offset,
                    crc: crc32c(&big),
                    chunk: big,
                },
            },
            &mut out,
        );
    }
    let begin_id = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Store {
                id,
                op: BlobOp::Begin,
            } => Some(*id),
            _ => None,
        })
        .expect("expected Begin");
    assert_eq!(copier.in_flight_chunks(), 0);
    assert!(
        !out.iter().any(|o| matches!(
            o,
            BlobOutput::Store {
                op: BlobOp::Write { .. },
                ..
            }
        )),
        "no Write before Begin completes"
    );

    // Complete Begin and drain the 4 buffered chunks WITHOUT answering any new
    // Wants: total buffered bytes must equal window * chunk (256 KiB) and each
    // Write buffer must be detached from the oversized 512 KiB frame buffer.
    out.clear();
    copier.store_done(3, begin_id, BlobDone::Begun(BlobWriteId(1)), &mut out);
    let mut buffered_bytes = 0usize;
    let mut writes_seen = 0usize;
    loop {
        let Some((write_id, data)) = out.iter().find_map(|o| match o {
            BlobOutput::Store {
                id,
                op: BlobOp::Write { data, .. },
            } => Some((*id, data.clone())),
            _ => None,
        }) else {
            break;
        };
        assert!(
            data.len() <= cfg.chunk,
            "chunk len {} > {}",
            data.len(),
            cfg.chunk
        );
        let ptr = data.as_ptr() as usize;
        let (lo, hi) = orig_ranges[writes_seen];
        assert!(
            ptr < lo || ptr >= hi,
            "oversized chunk buffer was sliced instead of copied, pinning the frame"
        );
        buffered_bytes += data.len();
        writes_seen += 1;
        out.clear();
        copier.store_done(3 + writes_seen as u64, write_id, BlobDone::Done, &mut out);
    }
    assert_eq!(writes_seen, 4);
    assert_eq!(buffered_bytes, bound);
    assert!(
        buffered_bytes <= cfg.window * cfg.chunk,
        "buffered bytes {buffered_bytes} exceeded window * chunk ({bound})"
    );

    // Also verify end-to-end heterogeneous copy intact (64 KiB pulling from 1 MiB).
    let members = BlobMembers::group(3).unwrap();
    let mut c0 = BlobConfig::new(4, 0, 1);
    c0.chunk = 64 << 10;
    c0.window = 4;
    c0.max_frame = 4 << 20;
    let mut c1 = BlobConfig::new(4, 1, 2);
    c1.chunk = 1 << 20;
    c1.window = 4;
    c1.max_frame = 4 << 20;
    let mut c2 = BlobConfig::new(4, 2, 3);
    c2.chunk = 64 << 10;
    c2.window = 4;
    c2.max_frame = 4 << 20;
    for c in [&mut c0, &mut c1, &mut c2] {
        c.retry = 40_000_000;
        c.pause = 150_000_000;
    }
    let mut sim = SimCluster::new_with_configs(0, &members, vec![c0, c1, c2], BTreeMap::new(), 707);
    let large = pattern_bytes(19, 1_500_000);
    let (large_ref, _) = sim.offer(1, 1, &large, 0).unwrap();
    sim.want(0, large_ref).unwrap();
    sim.want(2, large_ref).unwrap();
    sim.run_for(500_000_000);
    for node in [0, 1, 2] {
        assert_eq!(sim.node(node).store.get_bytes(large_ref), Some(&large[..]));
    }
}

#[test]
fn reuploading_same_blob_with_later_expiry_restages_without_want_or_chunk() {
    let members = BlobMembers::group(3).unwrap();
    let mut nodes: BTreeMap<u16, (BlobCopier, SimBlobStore)> = BTreeMap::new();
    for r in 0..3u16 {
        let mut cfg = BlobConfig::new(9, r, 500 + u64::from(r));
        cfg.retry = 50_000_000;
        cfg.pause = 200_000_000;
        cfg.offer_timeout = 1_000_000_000;
        let mut copier = BlobCopier::new(cfg, 0, members.clone(), BlobStart::Whole).unwrap();
        copier.set_role(0, Role::Primary, 0, false, &mut Vec::new());
        nodes.insert(r, (copier, SimBlobStore::new_shared()));
    }
    let payload = pattern_bytes(37, 4 << 20);
    let (blob, sha) = make_blob(&payload);

    let drive = |nodes: &mut BTreeMap<u16, (BlobCopier, SimBlobStore)>,
                 now: Nanos,
                 initial: Vec<(u16, BlobOutput)>|
     -> (Vec<(u16, u64, u64)>, usize, usize) {
        let mut q = VecDeque::from(initial);
        let mut held = Vec::new();
        let mut wants = 0usize;
        let mut chunks = 0usize;
        while let Some((from, item)) = q.pop_front() {
            match item {
                BlobOutput::Send { to, message } => {
                    if matches!(message.body, BlobBody::Want { .. }) {
                        wants += 1;
                    }
                    if matches!(message.body, BlobBody::Chunk { .. }) {
                        chunks += 1;
                    }
                    let mut next = Vec::new();
                    nodes
                        .get_mut(&to)
                        .unwrap()
                        .0
                        .receive(now, message, &mut next);
                    for o in next {
                        q.push_back((to, o));
                    }
                }
                BlobOutput::Store { id, op } => {
                    let mut next = Vec::new();
                    let (copier, store) = nodes.get_mut(&from).unwrap();
                    let done = store.exec(op);
                    copier.store_done(now, id, done, &mut next);
                    for o in next {
                        q.push_back((from, o));
                    }
                }
                BlobOutput::Held { id, expires, .. } => {
                    held.push((from, id, expires));
                }
                BlobOutput::Stopped => panic!("node {from} stopped"),
                _ => {}
            }
        }
        (held, wants, chunks)
    };

    // First upload at expires = 1_000 copies the 4 MiB body to peers.
    nodes.get_mut(&0).unwrap().1.put(&payload, 1_000);
    let mut out = Vec::new();
    nodes
        .get_mut(&0)
        .unwrap()
        .0
        .offer(0, 1, blob, sha, 1_000, &mut out)
        .unwrap();
    let initial: Vec<(u16, BlobOutput)> = out.into_iter().map(|o| (0, o)).collect();
    let (held1, wants1, chunks1) = drive(&mut nodes, 1, initial);
    assert_eq!(held1, vec![(0, 1, 1_000)]);
    assert!(wants1 > 0 && chunks1 > 0);
    for r in 0..3u16 {
        assert_eq!(
            nodes
                .get(&r)
                .unwrap()
                .1
                .durable
                .get(&Key::from(blob))
                .map(|b| b.expires),
            Some(1_000)
        );
    }

    // Second upload of the same 4 MiB blob with later expiry = 2_000 must
    // restage in place with zero Want / Chunk messages.
    nodes.get_mut(&0).unwrap().1.put(&payload, 2_000);
    let mut out = Vec::new();
    nodes
        .get_mut(&0)
        .unwrap()
        .0
        .offer(10, 2, blob, sha, 2_000, &mut out)
        .unwrap();
    let initial: Vec<(u16, BlobOutput)> = out.into_iter().map(|o| (0, o)).collect();
    let (held2, wants2, chunks2) = drive(&mut nodes, 11, initial);
    assert_eq!(held2, vec![(0, 2, 2_000)]);
    assert_eq!(wants2, 0, "second upload must not send BlobBody::Want");
    assert_eq!(chunks2, 0, "second upload must not send BlobBody::Chunk");
    for r in 0..3u16 {
        assert_eq!(
            nodes
                .get(&r)
                .unwrap()
                .1
                .durable
                .get(&Key::from(blob))
                .map(|b| b.expires),
            Some(2_000)
        );
    }
}

#[test]
fn restage_falls_back_to_peer_transfer_when_local_copy_vanishes() {
    let cfg = BlobConfig::new(1, 0, 99);
    let mut copier =
        BlobCopier::new(cfg, 0, BlobMembers::group(3).unwrap(), BlobStart::Whole).unwrap();
    let data = pattern_bytes(41, 4_096);
    let (blob, sha) = make_blob(&data);
    let mut out = Vec::new();

    copier.receive(
        0,
        BlobMessage {
            cluster_id: 1,
            partition: 0,
            from: 1,
            epoch: 0,
            stint: 0,
            view: 0,
            ask: 1,
            body: BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 2_000,
            },
        },
        &mut out,
    );
    let BlobOutput::Store {
        id: hstat,
        op: BlobOp::Stat { .. },
    } = out.remove(0)
    else {
        panic!("expected HaveStat");
    };
    copier.store_done(
        1,
        hstat,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 1_000,
        })),
        &mut out,
    );
    let restage_id = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Store {
                id,
                op:
                    BlobOp::Restage {
                        blob: rb,
                        expected_sha256,
                        expires,
                    },
            } if *rb == blob && *expected_sha256 == Some(sha) && *expires == 2_000 => Some(*id),
            _ => None,
        })
        .expect("expected BlobOp::Restage");
    assert!(
        !out.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                message: BlobMessage {
                    body: BlobBody::Want { .. },
                    ..
                },
                ..
            }
        )),
        "PresentNeedsUpgrade must not issue Want before Restage completes"
    );

    // Local staged copy vanishes before Restage runs -> Stat(None) falls back to Want.
    out.clear();
    copier.store_done(2, restage_id, BlobDone::Stat(None), &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                to,
                message: BlobMessage {
                    body: BlobBody::Want { blob: wb, offset: 0 },
                    ..
                },
            } if *wb == blob && (*to == 1 || *to == 2)
        )),
        "Restage returning Stat(None) must fall back to peer Want: {out:?}"
    );
}
