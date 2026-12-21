//! Verifies that a blocked `BlobStore::names` scan during peer blob sync runs
//! on `zr-blob-list` and does not block `zr-blob-copy` from completing uploads
//! across a 3-node group.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{DirStorage, GroupConfig, Inbound, PeerLinks, ReplicaConfig, Runtime};
use zr_cluster::Role;
use zr_core::{
    BlobPin, BlobRef, BlobStat, BlobStore, BlobWriteId, Lsn, PartitionId, RoutingSeed, StoreError,
    Timestamp,
};
use zr_io::{SimClock, SimDisk};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([29; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_secs(30);
const BLOB_LIST_TAG: u8 = 69;

fn quick_blobs(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 800 * MS;
    c.request_timeout = 50 * MS;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct NamesGate {
    armed: AtomicBool,
    entered: AtomicBool,
    released: AtomicBool,
    entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl NamesGate {
    fn new() -> (
        Arc<Self>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let gate = Arc::new(Self {
            armed: AtomicBool::new(false),
            entered: AtomicBool::new(false),
            released: AtomicBool::new(false),
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });
        (gate, entered_rx, release_tx)
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn is_entered(&self) -> bool {
        self.entered.load(Ordering::SeqCst)
    }

    fn maybe_block(&self) {
        if !self.armed.load(Ordering::SeqCst) {
            return;
        }
        if self.entered.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(tx) = lock(&self.entered_tx).take() {
            let _ = tx.send(());
        }
        if let Some(rx) = lock(&self.release_rx).take() {
            let _ = rx.recv();
        }
        self.released.store(true, Ordering::SeqCst);
    }
}

struct BlockingNamesStore {
    inner: Box<dyn BlobStore>,
    gate: Arc<NamesGate>,
}

impl BlobStore for BlockingNamesStore {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.inner.begin()
    }

    fn begin_for(&mut self, tenant: &[u8]) -> Result<BlobWriteId, StoreError> {
        self.inner.begin_for(tenant)
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        self.inner.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.inner.finish(id)
    }

    fn finish_staged(
        &mut self,
        id: BlobWriteId,
        expires: Timestamp,
    ) -> Result<BlobRef, StoreError> {
        self.inner.finish_staged(id, expires)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.inner.abort(id);
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read(blob, offset, buf)
    }

    fn read_for(
        &self,
        tenant: &[u8],
        blob: &BlobRef,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        self.inner.read_for(tenant, blob, offset, buf)
    }

    fn read_raw(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read_raw(blob, offset, buf)
    }

    fn stat(&self, blob: &BlobRef) -> Result<Option<BlobStat>, StoreError> {
        self.inner.stat(blob)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains(blob)
    }

    fn contains_for(&self, tenant: &[u8], blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains_for(tenant, blob)
    }

    fn share(&self) -> Option<Box<dyn BlobStore>> {
        self.inner.share().map(|inner| {
            Box::new(Self {
                inner,
                gate: self.gate.clone(),
            }) as Box<dyn BlobStore>
        })
    }

    fn stages(&self) -> bool {
        self.inner.stages()
    }

    fn pin(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) -> Result<(), StoreError> {
        self.inner.pin(blobs, out)
    }

    fn pin_for_key(
        &mut self,
        partition: PartitionId,
        key: &[u8],
        blobs: &[BlobRef],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        self.inner.pin_for_key(partition, key, blobs, out)
    }

    fn pin_batch_for_keys(
        &mut self,
        partition: PartitionId,
        groups: &[(&[u8], &[BlobRef])],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        self.inner.pin_batch_for_keys(partition, groups, out)
    }

    fn keep_staged(&mut self) -> Result<usize, StoreError> {
        self.inner.keep_staged()
    }

    fn sweep(&mut self, before: Timestamp, max: usize) -> Result<usize, StoreError> {
        self.inner.sweep(before, max)
    }

    fn pinned(&self, partition: PartitionId) -> Result<Lsn, StoreError> {
        self.inner.pinned(partition)
    }

    fn save_pinned(&mut self, partition: PartitionId, lsn: Lsn) -> Result<(), StoreError> {
        self.inner.save_pinned(partition, lsn)
    }

    fn swept(&self) -> Result<Timestamp, StoreError> {
        self.inner.swept()
    }

    fn quarantine(&mut self, blob: &BlobRef) -> Result<Option<Option<Timestamp>>, StoreError> {
        self.inner.quarantine(blob)
    }

    fn finish_copy(
        &mut self,
        id: BlobWriteId,
        blob: BlobRef,
        sha256: [u8; 32],
        expires: Option<Timestamp>,
    ) -> Result<Option<Timestamp>, StoreError> {
        self.inner.finish_copy(id, blob, sha256, expires)
    }

    fn names(
        &self,
        after: Option<&BlobRef>,
        max: usize,
        out: &mut Vec<(BlobRef, Option<Timestamp>)>,
    ) -> Result<bool, StoreError> {
        self.gate.maybe_block();
        self.inner.names(after, max, out)
    }

    fn scope_check(&self) -> u64 {
        self.inner.scope_check()
    }

    fn admits_for(&self, tenant: &[u8], blob: &BlobRef) -> bool {
        self.inner.admits_for(tenant, blob)
    }

    fn joined(&self) -> Result<bool, StoreError> {
        self.inner.joined()
    }

    fn mark_joined(&mut self) -> Result<(), StoreError> {
        self.inner.mark_joined()
    }

    fn sync_mark(&self, partition: PartitionId) -> Result<Option<Lsn>, StoreError> {
        self.inner.sync_mark(partition)
    }

    fn save_sync_mark(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        self.inner.save_sync_mark(partition, upto)
    }

    fn clear_sync_mark(&mut self, partition: PartitionId) -> Result<(), StoreError> {
        self.inner.clear_sync_mark(partition)
    }

    fn shared_by_group(&self) -> bool {
        self.inner.shared_by_group()
    }
}

enum Slot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Slot>>,
    gate: Arc<NamesGate>,
}

impl Net {
    fn new(n: usize, gate: Arc<NamesGate>) -> Arc<Self> {
        Arc::new(Self {
            nodes: Mutex::new((0..n).map(|_| Slot::Waiting(VecDeque::new())).collect()),
            gate,
        })
    }

    fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = Slot::Waiting(VecDeque::new());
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
            let Slot::Waiting(waiting) = std::mem::replace(slot, Slot::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, msg) in waiting {
            inbound.deliver(version, msg);
        }
        Ok(())
    }

    fn cluster(&self, _group: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        // Direct node 2's initial LIST requests to node 0 until node 0's
        // `names()` gate has been entered.
        if self.me == 2
            && to == 1
            && message.first() == Some(&BLOB_LIST_TAG)
            && !self.net.gate.is_entered()
        {
            return true;
        }
        let target = {
            let mut nodes = lock(&self.net.nodes);
            match &mut nodes[usize::from(to)] {
                Slot::Waiting(q) => {
                    if q.len() < 4096 {
                        q.push_back((version, message));
                    }
                    return true;
                }
                Slot::Running(inbound) => Some(inbound.clone()),
                Slot::Stopped => return false,
            }
        };
        if let Some(inbound) = target {
            inbound.deliver(version, message);
            true
        } else {
            false
        }
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = Slot::Stopped;
    }
}

fn start_node(
    me: u16,
    new_group: bool,
    disk: &SimDisk,
    net: &Arc<Net>,
    gate: Option<Arc<NamesGate>>,
) -> Runtime<zr_testkit::inbox::Inbox> {
    let raw =
        zr_blob::FileBlobStore::open(disk.dir("blobs"), zr_blob::BlobConfig::default()).unwrap();
    let mut gcfg = GroupConfig::new(254, me, 3, GROUP_SEED);
    gcfg.new_group = new_group;
    gcfg.tune = quick_blobs;
    gcfg.blob_copy_timeout = Duration::from_secs(2);
    let builder = Runtime::builder(zr_testkit::inbox::Inbox)
        .partitions(1)
        .configure(|c| {
            c.blob_ttl = Duration::from_secs(30);
            c.sweep_every = Duration::from_secs(5);
            c.scrub_rate = 0;
        })
        .storage(DirStorage::new(disk.dir("node")))
        .group(gcfg, net.links(me));
    let builder = match gate {
        Some(g) => builder.blobs(BlockingNamesStore {
            inner: Box::new(raw),
            gate: g,
        }),
        None => builder.blobs(raw),
    };
    builder.start().unwrap()
}

#[test]
fn uploads_complete_while_peer_names_scan_is_blocked() {
    let (gate, entered_rx, release_tx) = NamesGate::new();
    let net = Net::new(3, gate.clone());
    let disks: Vec<SimDisk> = (0..3)
        .map(|i| SimDisk::new(254 + i as u64, SimClock::new(0)))
        .collect();

    let mut nodes: Vec<Option<Runtime<zr_testkit::inbox::Inbox>>> = vec![
        Some(start_node(0, true, &disks[0], &net, Some(gate.clone()))),
        Some(start_node(1, true, &disks[1], &net, None)),
        Some(start_node(2, true, &disks[2], &net, None)),
    ];

    // Wait for a primary and store one initial blob.
    let deadline = Instant::now() + SETTLE;
    let initial = Bytes::from(vec![0xAB; 2048]);
    let mut primary = None;
    while primary.is_none() {
        assert!(Instant::now() < deadline, "no primary elected");
        for (i, slot) in nodes.iter().enumerate() {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            if rt
                .members(0)
                .ok()
                .and_then(|m| m.active().map(|a| a.consensus_role))
                == Some(Role::Primary)
                && rt
                    .handle()
                    .store_blob(initial.clone())
                    .wait_timeout(PATIENCE)
                    .is_ok_and(|r| r.is_ok())
            {
                primary = Some(i);
                break;
            }
        }
        if primary.is_none() {
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    // Stop node 2, remove its `joined.mark` so it re-syncs from node 0, and arm
    // node 0's `names()` gate.
    nodes[2].take().unwrap().shutdown();
    let blobs2 = disks[2].dir("blobs");
    let _ = blobs2.remove("joined.mark");
    blobs2.sync().unwrap();
    gate.arm();
    net.restart(2);
    nodes[2] = Some(start_node(2, false, &disks[2], &net, None));

    // Wait until node 0's `zr-blob-list` thread is blocked inside `names()`.
    entered_rx
        .recv_timeout(SETTLE)
        .expect("node 0 names() was not invoked while node 2 synced");

    // Multiple uploads through the current primary must complete promptly while
    // node 0's `names()` remains blocked on `zr-blob-list`. Because node 0 is
    // participating in replication, reading each uploaded blob back via node 0
    // (or completing via quorum while node 0's `zr-blob-list` is blocked) proves
    // `zr-blob-copy` is unblocked.
    let upload_deadline = Instant::now() + SETTLE;
    for i in 0..4u8 {
        let payload = vec![i.wrapping_add(1); 4096];
        let uploaded = loop {
            assert!(
                Instant::now() < upload_deadline,
                "upload {i} could not find primary while names() was blocked"
            );
            let mut result = None;
            for node in nodes.iter().take(2) {
                let rt = node.as_ref().unwrap();
                if rt
                    .members(0)
                    .ok()
                    .and_then(|m| m.active().map(|a| a.consensus_role))
                    != Some(Role::Primary)
                {
                    continue;
                }
                match rt
                    .handle()
                    .store_blob(payload.clone())
                    .wait_timeout(PATIENCE)
                    .unwrap_or_else(|_| panic!("upload {i} timed out while names() was blocked"))
                {
                    Ok(blob) => {
                        result = Some(blob);
                        break;
                    }
                    Err(e) if e.code == zr_core::RefusalCode::NotLeader => continue,
                    Err(e) => panic!("upload {i} refused while names() was blocked: {e:?}"),
                }
            }
            if let Some(blob) = result {
                break blob;
            }
            std::thread::sleep(Duration::from_millis(15));
        };
        let read_back = nodes[0]
            .as_ref()
            .unwrap()
            .handle()
            .load_blob(uploaded)
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("load_blob {i} timed out while names() was blocked"))
            .unwrap();
        assert_eq!(&read_back[..], &payload[..]);
    }
    assert!(
        !gate.released.load(Ordering::SeqCst),
        "node 0 names() gate must still be blocked when uploads complete"
    );

    // Release node 0's `names()` gate and confirm node 2 finishes syncing.
    release_tx.send(()).unwrap();
    let sync_deadline = Instant::now() + SETTLE;
    while !nodes[2].as_ref().unwrap().health().blobs_whole
        || nodes[2].as_ref().unwrap().health().blobs_wanted != 0
    {
        assert!(
            Instant::now() < sync_deadline,
            "node 2 did not reach blobs_whole after releasing names() gate"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}
