//! Stand-in integration and deterministic schedule tests for the RDMA session
//! layer, credit flow control, kind-5 control frames, switching and fallback
//! across three traffic lanes, receive lock, resend block, sealing setup, and
//! strict SEND-number uniqueness.

#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::rdma::control::{
    AcceptFrame, ControlError, ControlFrame, Decoded, LaneEndpoint, MAX_PING_PAYLOAD, NoReason,
    OfferFrame, ProbePayload, Sealing, message_lane, message_partition,
};
use zero_rs_runtime::rdma::select::{
    BACKOFF_MAX, CREDIT_STALL_TIMEOUT, Cause, GUARD_SAMPLES, GuardMeasurement, HANDOVER_BOUND,
    PeerState, REPEAT_INTERVAL, RdmaMode, SETUP_TIMEOUT,
};
use zero_rs_runtime::rdma::session::{
    AskWord, ClassLimits, DEFAULT_MAX_MESSAGE, Direction, Entropy, HandoverState, InboundWrap,
    KeyParams, Node, NodeConfig, PeerGates, PeerSender, PeerShared, RdmaKeys, SessionHandle,
    SessionSpec, TcpWriteBatch, Transport, WireItem, encode_tcp_message, parse_tcp_wire,
};
use zero_rs_runtime::rdma::wait::Wake;
use zero_rs_runtime::{Inbound, KeyPlacement};
use zr_base::Rng;
use zr_io::rdma::buffers::Shape;
use zr_io::rdma::frame::{AAD_LEN, Header, Lane, RecordingSeal, Refused, Seal, TAG_LEN, Writer};
use zr_io::rdma::stand_in::{Fabric, ReceiveSpec, StandIn};
use zr_io::rdma::verbs::{LinkLayer, Verbs};

const CLUSTER: u64 = 0x1122_3344_5566_7788;
const TAG_PROTO: u8 = 1;
const TAG_CTRL: u8 = 9;
const TAG_BULK: u8 = 10;
/// Payload extra length so `4 + 23 + extra == 32_736` (exact one unsealed fragment).
const FULL_UNSEALED_EXTRA: usize = 32_736 - 27;
/// Payload extra length so `4 + 23 + extra == 32_720` (exact one sealed fragment).
const FULL_SEALED_EXTRA: usize = 32_720 - 27;

const SMALL_SHAPES: [Shape; 3] = [
    Shape {
        recv: 8,
        send: 4,
        inline: 64,
    },
    Shape {
        recv: 8,
        send: 4,
        inline: 64,
    },
    Shape {
        recv: 8,
        send: 4,
        inline: 64,
    },
];

const fn tag_for(lane: Lane) -> u8 {
    match lane {
        Lane::Protocol => TAG_PROTO,
        Lane::Control => TAG_CTRL,
        Lane::Bulk => TAG_BULK,
    }
}

/// Builds a valid peer message whose header carries `tag`, `cluster`,
/// `partition`, and `sender` at bytes 13..15, followed by `seq` and optional
/// deterministic payload bytes.
fn make_msg(lane: Lane, partition: u32, sender: u16, seq: u64, extra_len: usize) -> Bytes {
    let mut buf = Vec::with_capacity(23 + extra_len);
    buf.push(tag_for(lane));
    buf.extend_from_slice(&CLUSTER.to_le_bytes());
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&sender.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    for i in 0..extra_len {
        buf.push((seq as u8).wrapping_add((i & 0xff) as u8));
    }
    Bytes::from(buf)
}

fn msg_sender(msg: &[u8]) -> u16 {
    u16::from_le_bytes([msg[13], msg[14]])
}

fn msg_seq(msg: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&msg[15..23]);
    u64::from_le_bytes(raw)
}

fn check_msg_pattern(msg: &[u8]) {
    let seq = msg_seq(msg);
    for (i, &b) in msg[23..].iter().enumerate() {
        assert_eq!(
            b,
            (seq as u8).wrapping_add((i & 0xff) as u8),
            "corrupted payload at byte {i} of seq {seq}"
        );
    }
}

#[derive(Clone, Debug)]
struct DeliveredRecord {
    version: u16,
    sender: u16,
    lane: Lane,
    partition: u32,
    seq: u64,
    bytes: Bytes,
}

#[derive(Default)]
struct RecorderInner {
    items: Vec<DeliveredRecord>,
    events: Vec<String>,
    refusals: Vec<String>,
    placement: KeyPlacement,
}

struct RecordingInbound {
    inner: Mutex<RecorderInner>,
    count: AtomicU64,
}

impl RecordingInbound {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(RecorderInner::default()),
            count: AtomicU64::new(0),
        })
    }

    fn with_placement(placement: KeyPlacement) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(RecorderInner {
                placement,
                ..RecorderInner::default()
            }),
            count: AtomicU64::new(0),
        })
    }

    fn record_event(&self, label: impl Into<String>) {
        self.inner.lock().unwrap().events.push(label.into());
    }

    fn events(&self) -> Vec<String> {
        self.inner.lock().unwrap().events.clone()
    }

    fn snapshot(&self) -> Vec<DeliveredRecord> {
        self.inner.lock().unwrap().items.clone()
    }

    fn clear(&self) {
        self.inner.lock().unwrap().items.clear();
        self.count.store(0, Ordering::Relaxed);
    }

    fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed) as usize
    }

    fn lane_seqs(&self, sender: u16, lane: Lane) -> Vec<u64> {
        self.inner
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|r| r.sender == sender && r.lane == lane)
            .map(|r| r.seq)
            .collect()
    }

    fn bulk_partition_seqs(&self, sender: u16, partition: u32) -> Vec<u64> {
        self.inner
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|r| r.sender == sender && r.lane == Lane::Bulk && r.partition == partition)
            .map(|r| r.seq)
            .collect()
    }

    fn refusals(&self) -> Vec<String> {
        self.inner.lock().unwrap().refusals.clone()
    }
}

impl Inbound for RecordingInbound {
    fn deliver(&self, version: u16, message: Bytes) {
        let lane = message_lane(&message);
        let partition = message_partition(&message);
        let sender = msg_sender(&message);
        let seq = msg_seq(&message);
        let mut g = self.inner.lock().unwrap();
        g.events.push(format!("deliver:{sender}:{lane:?}:{seq}"));
        g.items.push(DeliveredRecord {
            version,
            sender,
            lane,
            partition,
            seq,
            bytes: message,
        });
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    fn placement(&self) -> KeyPlacement {
        self.inner.lock().unwrap().placement
    }

    fn peer_refused(&self, why: String) {
        self.inner.lock().unwrap().refusals.push(why);
    }
}

/// FNV-1a-style 64-bit mixer deriving a deterministic symmetric key id from
/// `(cluster_id, sender, receiver, lane, session_id, nonce_a, nonce_b, epoch)`.
fn derive_test_key(params: KeyParams) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&mut h, &params.cluster_id.to_le_bytes());
    mix(&mut h, &params.sender.to_le_bytes());
    mix(&mut h, &params.receiver.to_le_bytes());
    mix(&mut h, &[params.lane.as_u8()]);
    mix(&mut h, &params.session_id.to_le_bytes());
    mix(&mut h, &params.nonce_a);
    mix(&mut h, &params.nonce_b);
    mix(&mut h, &params.epoch.to_le_bytes());
    h
}

/// Shared registry asserting that no `(key_id, epoch, send_number)` pair is
/// ever sealed twice across lanes, switches, epochs, or sessions.
#[derive(Default)]
struct SealLedger {
    sealed: HashSet<(u64, u64, u64)>,
    duplicates: u64,
    opened: u64,
    epochs_seen: HashSet<u64>,
}

struct TrackedSeal {
    key_id: u64,
    epoch: u64,
    inner: RecordingSeal,
    ledger: Arc<Mutex<SealLedger>>,
}

impl Seal for TrackedSeal {
    fn seal(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) {
        self.inner.seal(number, aad, payload, tag);
        let mut g = self.ledger.lock().unwrap();
        g.epochs_seen.insert(self.epoch);
        if !g.sealed.insert((self.key_id, self.epoch, number)) {
            g.duplicates += 1;
        }
    }

    fn open(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refused> {
        self.inner.open(number, aad, payload, tag)?;
        self.ledger.lock().unwrap().opened += 1;
        Ok(())
    }
}

struct TestKeys {
    gen_out: AtomicU64,
    gen_in: AtomicU64,
    epoch_len: u64,
    ledger: Arc<Mutex<SealLedger>>,
}

impl TestKeys {
    fn new(epoch_len: u64, ledger: Arc<Mutex<SealLedger>>) -> Arc<Self> {
        Arc::new(Self {
            gen_out: AtomicU64::new(1),
            gen_in: AtomicU64::new(1),
            epoch_len,
            ledger,
        })
    }

    fn bump_out(&self) {
        self.gen_out.fetch_add(1, Ordering::SeqCst);
    }
}

impl RdmaKeys for TestKeys {
    fn generation(&self, _peer: u16, dir: Direction) -> Option<u64> {
        let g = match dir {
            Direction::Out => self.gen_out.load(Ordering::SeqCst),
            Direction::In => self.gen_in.load(Ordering::SeqCst),
        };
        (g > 0).then_some(g)
    }

    fn seal_for(&self, params: KeyParams, generation: u64) -> Option<Box<dyn Seal + Send>> {
        if self.generation(params.peer, params.direction) != Some(generation) {
            return None;
        }
        let key_id = derive_test_key(params);
        Some(Box::new(TrackedSeal {
            key_id,
            epoch: params.epoch,
            inner: RecordingSeal::new(key_id, self.epoch_len),
            ledger: Arc::clone(&self.ledger),
        }))
    }
}

struct WireEntry {
    version: u16,
    item: WireItem,
}

/// Deterministic two-node harness modelling one-way dialled TCP links and one
/// shared stand-in RDMA fabric between replica `0` (offerer) and replica `1`
/// (acceptor).
struct PairHarness {
    fabric: Fabric,
    node0: Node<StandIn>,
    node1: Node<StandIn>,
    shared0: Arc<PeerShared>,
    shared1: Arc<PeerShared>,
    sender0: PeerSender<StandIn>,
    sender1: PeerSender<StandIn>,
    in0: Arc<RecordingInbound>,
    in1: Arc<RecordingInbound>,
    wrap0: InboundWrap,
    wrap1: InboundWrap,
    tcp_0_to_1: VecDeque<WireEntry>,
    tcp_1_to_0: VecDeque<WireEntry>,
    v0_to_1: u16,
    v1_to_0: u16,
    now: Instant,
}

impl PairHarness {
    fn new(seed: u64) -> Self {
        Self::with_configs(seed, |_, _| {})
    }

    fn with_configs(seed: u64, customize: impl FnOnce(&mut NodeConfig, &mut NodeConfig)) -> Self {
        let fabric = Fabric::new(seed);
        let mut cfg0 = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
        let mut cfg1 = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
        cfg0.entropy = Entropy::seeded(seed ^ 0xA5A5_1111);
        cfg1.entropy = Entropy::seeded(seed ^ 0x5A5A_2222);
        customize(&mut cfg0, &mut cfg1);

        let in0 = RecordingInbound::new();
        let in1 = RecordingInbound::new();
        let mut node0 = Node::open(fabric.stand_in(), cfg0, in0.clone(), 4).unwrap();
        let mut node1 = Node::open(fabric.stand_in(), cfg1, in1.clone(), 4).unwrap();

        let (shared0, mut sender0) = node0.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
        let (shared1, mut sender1) = node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
        let now = Instant::now();

        node0.set_tcp_out(1, true, 1, now);
        node0.set_tcp_in(1, true, 1, now);
        node1.set_tcp_out(0, true, 1, now);
        node1.set_tcp_in(0, true, 1, now);
        sender0.set_tcp_connection(true, 1);
        sender1.set_tcp_connection(true, 1);

        let wrap0 = node0.wrap_inbound(in0.clone());
        let wrap1 = node1.wrap_inbound(in1.clone());

        Self {
            fabric,
            node0,
            node1,
            shared0,
            shared1,
            sender0,
            sender1,
            in0,
            in1,
            wrap0,
            wrap1,
            tcp_0_to_1: VecDeque::new(),
            tcp_1_to_0: VecDeque::new(),
            v0_to_1: 1,
            v1_to_0: 1,
            now,
        }
    }

    fn step_sender0(&mut self) -> Vec<WireItem> {
        let mut batch = TcpWriteBatch::default();
        self.sender0.step(self.now, &mut batch);
        let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
        for item in &items {
            self.tcp_0_to_1.push_back(WireEntry {
                version: self.v0_to_1,
                item: item.clone(),
            });
        }
        items
    }

    fn step_sender1(&mut self) -> Vec<WireItem> {
        let mut batch = TcpWriteBatch::default();
        self.sender1.step(self.now, &mut batch);
        let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
        for item in &items {
            self.tcp_1_to_0.push_back(WireEntry {
                version: self.v1_to_0,
                item: item.clone(),
            });
        }
        items
    }

    fn deliver_one_0_to_1(&mut self) -> Option<WireItem> {
        let entry = self.tcp_0_to_1.pop_front()?;
        match &entry.item {
            WireItem::Message(bytes) => self.wrap1.deliver(entry.version, bytes.clone()),
            WireItem::Control(frame) => self.node1.on_control_frame(0, frame.clone(), self.now),
            WireItem::UnknownControlSubKind(sub) => {
                self.node1
                    .on_decoded_control(0, Decoded::UnknownSubKind(*sub), self.now);
            }
            WireItem::KeepAlive | WireItem::SkippedNodeFrame => {}
        }
        Some(entry.item)
    }

    fn deliver_one_1_to_0(&mut self) -> Option<WireItem> {
        let entry = self.tcp_1_to_0.pop_front()?;
        match &entry.item {
            WireItem::Message(bytes) => self.wrap0.deliver(entry.version, bytes.clone()),
            WireItem::Control(frame) => self.node0.on_control_frame(1, frame.clone(), self.now),
            WireItem::UnknownControlSubKind(sub) => {
                self.node0
                    .on_decoded_control(1, Decoded::UnknownSubKind(*sub), self.now);
            }
            WireItem::KeepAlive | WireItem::SkippedNodeFrame => {}
        }
        Some(entry.item)
    }

    fn pump_round(&mut self) {
        self.step_sender0();
        self.step_sender1();
        while self.deliver_one_0_to_1().is_some() {}
        while self.deliver_one_1_to_0().is_some() {}
        self.node0.poll_batch(self.now);
        self.node1.poll_batch(self.now);
    }

    fn pump_many(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.pump_round();
        }
    }

    fn bring_up(&mut self) -> u64 {
        let sid = self.node0.try_offer(1, self.now).expect("offer emitted");
        for _ in 0..32 {
            self.pump_round();
            let s0_rdma = Lane::ALL
                .iter()
                .all(|&l| self.sender0.transport(l) == Transport::Rdma(sid));
            let s1_rdma = Lane::ALL
                .iter()
                .all(|&l| self.sender1.transport(l) == Transport::Rdma(sid));
            let g0_open = self
                .node0
                .active_session(1)
                .is_some_and(|s| Lane::ALL.iter().all(|&l| s.is_gate_open(l)));
            let g1_open = self
                .node1
                .active_session(0)
                .is_some_and(|s| Lane::ALL.iter().all(|&l| s.is_gate_open(l)));
            if s0_rdma && s1_rdma && g0_open && g1_open {
                return sid;
            }
        }
        panic!("session {sid} failed to bring all three lanes up on RDMA");
    }

    fn send_from_0(&self, lane: Lane, partition: u32, seq: u64, extra_len: usize) -> bool {
        let msg = make_msg(lane, partition, 0, seq, extra_len);
        self.shared0.queues().try_send(self.v0_to_1, msg, self.now)
    }

    fn send_from_1(&self, lane: Lane, partition: u32, seq: u64, extra_len: usize) -> bool {
        let msg = make_msg(lane, partition, 1, seq, extra_len);
        self.shared1.queues().try_send(self.v1_to_0, msg, self.now)
    }

    fn stop_and_assert_clean(self) {
        let fabric = self.fabric;
        let now = self.now;
        drop(self.sender0);
        drop(self.sender1);
        drop(self.wrap0);
        drop(self.wrap1);
        drop(self.shared0);
        drop(self.shared1);
        let _ = self.node0.stop(now);
        let _ = self.node1.stop(now);
        assert_eq!(fabric.mapped_regions(), 0, "all mapped regions freed");
        assert_eq!(fabric.posted_receive_count(), 0, "all receives freed");
    }
}

fn rdma_seed_count(default: u64) -> u64 {
    std::env::var("ZR_RDMA_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

// ============================================================================
// Credits and back-pressure
// ============================================================================

#[test]
fn the_sender_never_has_more_out_than_its_credits() {
    let mut h = PairHarness::new(101);
    h.bring_up();
    // Settle initial probe/credit-only completions first.
    h.pump_many(6);

    // Enqueue 80 exact-fragment messages per lane while node 1 withholds polling.
    let count = 80u64;
    for lane in Lane::ALL {
        for seq in 0..count {
            assert!(h.send_from_0(lane, 0, seq, FULL_UNSEALED_EXTRA));
        }
    }

    for _ in 0..10 {
        h.step_sender0();
        for lane in Lane::ALL {
            let b = u64::from(Shape::LANES[lane.index()].send);
            assert!(
                h.sender0.max_outstanding(lane) <= b,
                "lane {lane:?} exceeded credit window B={b}: max={}",
                h.sender0.max_outstanding(lane)
            );
            assert!(
                h.sender0.outstanding(lane) <= b,
                "lane {lane:?} currently exceeded B={b}: out={}",
                h.sender0.outstanding(lane)
            );
        }
    }

    // Drain receiver gradually and ensure every message arrives once in order.
    for _ in 0..200 {
        h.pump_round();
        if h.in1.len() == (count as usize) * 3 {
            break;
        }
    }
    for lane in Lane::ALL {
        let b = u64::from(Shape::LANES[lane.index()].send);
        assert_eq!(h.sender0.max_outstanding(lane), b);
        let got = h.in1.lane_seqs(0, lane);
        let expected: Vec<u64> = (0..count).collect();
        assert_eq!(got, expected, "exact FIFO delivery on {lane:?}");
    }
    h.stop_and_assert_clean();
}

#[test]
fn credits_return_in_halves_and_on_every_send() {
    let mut h = PairHarness::new(102);
    h.bring_up();
    h.pump_many(8);

    // Control lane has B = 8, so half-window B/2 = 4. Account for any
    // unacknowledged non-data fragment (e.g. gate-open credit-only) already counted.
    let init_unreported = h
        .node1
        .active_session(0)
        .unwrap()
        .unreported_credits(Lane::Control);
    assert!(init_unreported < 4);
    let to_half = 4 - init_unreported;
    let baseline_co = h.sender1.credit_only_posted(Lane::Control);

    // Send fewer than B/2 total unreported buffers; node 1 delivers them without
    // posting a standalone credit-only fragment.
    for seq in 0..(to_half - 1) {
        assert!(h.send_from_0(Lane::Control, 0, seq, 28_000));
        h.step_sender0();
        h.node1.poll_batch(h.now);
        h.step_sender1();
    }
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Control),
        (0..(to_half - 1)).collect::<Vec<_>>()
    );
    assert_eq!(
        h.sender1.credit_only_posted(Lane::Control),
        baseline_co,
        "fewer than B/2 delivered buffers must not emit a credit-only fragment"
    );

    // Crossing B/2 = 4 emits exactly one credit-only fragment.
    assert!(h.send_from_0(Lane::Control, 0, to_half - 1, 28_000));
    h.step_sender0();
    h.node1.poll_batch(h.now);
    h.step_sender1();
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Control),
        (0..to_half).collect::<Vec<_>>()
    );
    assert_eq!(
        h.sender1.credit_only_posted(Lane::Control),
        baseline_co + 1,
        "reaching B/2 delivered buffers emits one credit-only fragment"
    );

    // Bidirectional flow: when node 1 sends data alongside delivering node 0's
    // fragments, credits piggyback on every data SEND with zero extra credit-only fragments.
    let bidir_base = h.sender1.credit_only_posted(Lane::Control);
    for seq in to_half..(to_half + 12) {
        assert!(h.send_from_0(Lane::Control, 0, seq, 28_000));
        h.step_sender0();
        h.node1.poll_batch(h.now);
        assert!(h.send_from_1(Lane::Control, 0, seq - to_half, 28_000));
        h.step_sender1();
        h.node0.poll_batch(h.now);
    }
    assert_eq!(
        h.sender1.credit_only_posted(Lane::Control),
        bidir_base,
        "bidirectional traffic piggybacks credits without extra credit-only fragments"
    );
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Control).len(),
        (to_half + 12) as usize
    );
    assert_eq!(h.in0.lane_seqs(1, Lane::Control).len(), 12);
    h.stop_and_assert_clean();
}

#[test]
fn a_credit_stall_ends_the_session_after_two_seconds() {
    let mut h = PairHarness::new(103);
    let sid = h.bring_up();
    h.pump_many(6);

    // Saturate Control lane (B = 8) with 12 full fragments while node 1 stops polling.
    for seq in 0..12u64 {
        assert!(h.send_from_0(Lane::Control, 0, seq, 28_000));
    }
    h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Control), Transport::Rdma(sid));
    assert_eq!(h.sender0.outstanding(Lane::Control), 8);

    // Just before 2 seconds, still on RDMA.
    h.now += CREDIT_STALL_TIMEOUT - Duration::from_millis(1);
    h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Control), Transport::Rdma(sid));

    // At 2 seconds, credit stall closes the session and enters Holding.
    h.now += Duration::from_millis(1);
    h.step_sender0();
    assert!(matches!(
        h.sender0.transport(Lane::Control),
        Transport::Holding(_) | Transport::Tcp
    ));
    h.node0.tick(h.now);
    assert!(
        h.node0
            .stats(h.now)
            .counters
            .cause_count(Cause::CreditStall)
            >= 1,
        "credit stall cause recorded"
    );

    // Let Down frames exchange and verify all 12 messages arrive once in order.
    h.pump_many(40);
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Control),
        (0..12u64).collect::<Vec<_>>()
    );
    h.stop_and_assert_clean();
}

// ============================================================================
// Switching, fallback, single-poster rule, dead/restarted peers, TCP gate close
// ============================================================================

#[test]
fn messages_cross_a_switch_once_and_in_order() {
    let total_seeds = rdma_seed_count(10_000);
    let batch_size = 128u64;
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(total_seeds.div_ceil(batch_size).max(1) as usize);
    let next_batch = AtomicU64::new(0);
    let total_switches = AtomicU64::new(0);
    let total_fallbacks = AtomicU64::new(0);

    thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    loop {
                        let b = next_batch.fetch_add(1, Ordering::Relaxed);
                        let start = b.saturating_mul(batch_size);
                        if start >= total_seeds {
                            break;
                        }
                        let end = (start + batch_size).min(total_seeds);

                        // Reuse registered small-shape buffer slots within each 128-seed batch.
                        let mut h =
                            PairHarness::with_configs(start ^ 0x517c_c1b7_2722_0a95, |c0, c1| {
                                c0.shapes = SMALL_SHAPES;
                                c1.shapes = SMALL_SHAPES;
                            });
                        let mut next_proto = 0u64;
                        let mut next_ctrl = 0u64;
                        let mut next_bulk_part = [0u64; 4];

                        for seed in start..end {
                            let mut rng =
                                Rng::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE);
                            let base_proto = next_proto;
                            let base_ctrl = next_ctrl;
                            let base_bulk = next_bulk_part;

                            // Clear backoff by advancing virtual clock past BACKOFF_MAX + drain.
                            h.now += BACKOFF_MAX + Duration::from_secs(1);
                            h.node0.drain_pairs(h.now);
                            h.node1.drain_pairs(h.now);
                            let _ = h.node0.try_offer(1, h.now);

                            let steps = 18 + rng.below(14);
                            let close_at = 6 + rng.below(10);
                            for step in 0..steps {
                                let lane = Lane::ALL[rng.below(3) as usize];
                                let extra = if lane == Lane::Bulk && rng.chance(1, 5) {
                                    36_000
                                } else {
                                    rng.below(128) as usize
                                };
                                match lane {
                                    Lane::Protocol => {
                                        if h.send_from_0(lane, 0, next_proto, extra) {
                                            next_proto += 1;
                                        }
                                    }
                                    Lane::Control => {
                                        if h.send_from_0(lane, 0, next_ctrl, extra) {
                                            next_ctrl += 1;
                                        }
                                    }
                                    Lane::Bulk => {
                                        let p = rng.below(4) as usize;
                                        if h.send_from_0(lane, p as u32, next_bulk_part[p], extra) {
                                            next_bulk_part[p] += 1;
                                        }
                                    }
                                }

                                if step == close_at {
                                    match rng.below(3) {
                                        0 => {
                                            let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
                                        }
                                        1 => {
                                            let _ = h.node1.close_active(0, Cause::PeerDown, h.now);
                                        }
                                        _ => {
                                            if let Some(s) = h.node0.active_session(1) {
                                                let l = rng.below(3) as usize;
                                                h.fabric.fail_qp(s.postings[l].qp_num);
                                            }
                                        }
                                    }
                                }

                                // Randomly interleave sender steps, TCP delivery, and RDMA polling.
                                match rng.below(4) {
                                    0 => {
                                        h.step_sender0();
                                        h.step_sender1();
                                        h.deliver_one_0_to_1();
                                        h.deliver_one_1_to_0();
                                    }
                                    1 => {
                                        h.node0.poll_batch(h.now);
                                        h.node1.poll_batch(h.now);
                                        h.step_sender0();
                                        h.step_sender1();
                                    }
                                    2 => {
                                        h.deliver_one_0_to_1();
                                        h.node1.poll_batch(h.now);
                                        h.deliver_one_1_to_0();
                                        h.node0.poll_batch(h.now);
                                    }
                                    _ => {
                                        h.pump_round();
                                    }
                                }
                                h.now += Duration::from_millis(1);
                            }

                            // Drain remaining frames cleanly before checking per-seed delivery.
                            for _ in 0..80 {
                                h.pump_round();
                                h.now += Duration::from_millis(2);
                                let expected_total = (next_proto - base_proto)
                                    + (next_ctrl - base_ctrl)
                                    + (0..4)
                                        .map(|p| next_bulk_part[p] - base_bulk[p])
                                        .sum::<u64>();
                                if h.in1.len() as u64 == expected_total
                                    && h.tcp_0_to_1.is_empty()
                                    && h.tcp_1_to_0.is_empty()
                                {
                                    break;
                                }
                            }

                            assert_eq!(
                                h.in1.lane_seqs(0, Lane::Protocol),
                                (base_proto..next_proto).collect::<Vec<_>>(),
                                "seed {seed}: protocol stream mismatch"
                            );
                            assert_eq!(
                                h.in1.lane_seqs(0, Lane::Control),
                                (base_ctrl..next_ctrl).collect::<Vec<_>>(),
                                "seed {seed}: control stream mismatch"
                            );
                            for p in 0..4usize {
                                assert_eq!(
                                    h.in1.bulk_partition_seqs(0, p as u32),
                                    (base_bulk[p]..next_bulk_part[p]).collect::<Vec<_>>(),
                                    "seed {seed}: bulk partition {p} stream mismatch"
                                );
                            }
                            h.in1.clear();
                            h.in0.clear();

                            // Close any active session at seed boundary and drain slots for next seed.
                            let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
                            for _ in 0..24 {
                                h.pump_round();
                                h.node0.drain_pairs(h.now);
                                h.node1.drain_pairs(h.now);
                                if h.tcp_0_to_1.is_empty()
                                    && h.tcp_1_to_0.is_empty()
                                    && Lane::ALL
                                        .iter()
                                        .all(|&l| h.sender0.transport(l) == Transport::Tcp)
                                    && Lane::ALL
                                        .iter()
                                        .all(|&l| h.sender1.transport(l) == Transport::Tcp)
                                {
                                    break;
                                }
                            }
                            h.now += Duration::from_millis(120);
                            h.node0.tick(h.now);
                            h.node1.tick(h.now);
                            h.pump_many(8);
                            h.node0.drain_pairs(h.now);
                            h.node1.drain_pairs(h.now);
                        }

                        let c = h.node0.stats(h.now).counters;
                        total_switches.fetch_add(c.rdma_switches, Ordering::Relaxed);
                        total_fallbacks.fetch_add(c.rdma_fallbacks, Ordering::Relaxed);
                        h.stop_and_assert_clean();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });
    assert!(
        total_switches.load(Ordering::Relaxed) > 0,
        "10,000-seed sweep must actually switch lanes onto RDMA"
    );
    assert!(
        total_fallbacks.load(Ordering::Relaxed) > 0,
        "10,000-seed sweep must exercise fallbacks back to TCP"
    );

    // Multi-threaded concurrent senders (4 producers per lane = 12 threads) crossing switches
    // and fallbacks simultaneously: verify per-sender FIFO on protocol/control and
    // per-partition FIFO on bulk.
    let fabric = Fabric::new(888);
    let mut cfg0 = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
    let mut cfg1 = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
    cfg0.entropy = Entropy::seeded(8880);
    cfg1.entropy = Entropy::seeded(8881);
    let in0 = RecordingInbound::new();
    let in1 = RecordingInbound::new();
    let mut node0 = Node::open(fabric.stand_in(), cfg0, in0.clone(), 4).unwrap();
    let mut node1 = Node::open(fabric.stand_in(), cfg1, in1.clone(), 4).unwrap();
    let (shared0, mut sender0) = node0.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    let (shared1, mut sender1) = node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let now = Instant::now();
    node0.set_tcp_out(1, true, 1, now);
    node0.set_tcp_in(1, true, 1, now);
    node1.set_tcp_out(0, true, 1, now);
    node1.set_tcp_in(0, true, 1, now);
    sender0.set_tcp_connection(true, 1);
    sender1.set_tcp_connection(true, 1);
    let wrap0 = Arc::new(node0.wrap_inbound(in0.clone()));
    let wrap1 = Arc::new(node1.wrap_inbound(in1.clone()));

    let per_producer = 60u64;
    let producers_per_lane = 4u64;
    let total_producers = producers_per_lane * 3;
    let expected_total = (per_producer * total_producers) as usize;
    let producers_done = Arc::new(AtomicU64::new(0));
    let stop_senders = Arc::new(AtomicBool::new(false));
    let wire_0_to_1: Arc<Mutex<VecDeque<WireItem>>> = Arc::new(Mutex::new(VecDeque::new()));
    let wire_1_to_0: Arc<Mutex<VecDeque<WireItem>>> = Arc::new(Mutex::new(VecDeque::new()));
    let mut switched_once = false;
    let mut closed_once = false;

    thread::scope(|scope| {
        let mut p_handles = Vec::new();
        for lane in Lane::ALL {
            for pid in 0..producers_per_lane {
                let q = Arc::clone(shared0.queues());
                let pd = Arc::clone(&producers_done);
                p_handles.push(scope.spawn(move || {
                    for seq in 0..per_producer {
                        let tagged_seq = (pid << 32) | seq;
                        let part = if lane == Lane::Bulk { pid as u32 } else { 0 };
                        let msg = make_msg(lane, part, 0, tagged_seq, 64);
                        while !q.try_send(1, msg.clone(), Instant::now()) {
                            thread::sleep(Duration::from_micros(25));
                        }
                        if seq.is_multiple_of(15) {
                            thread::yield_now();
                        }
                    }
                    pd.fetch_add(1, Ordering::Release);
                }));
            }
        }

        let w01 = Arc::clone(&wire_0_to_1);
        let stop0 = Arc::clone(&stop_senders);
        let s0_handle = scope.spawn(move || {
            let mut batch = TcpWriteBatch::default();
            while !stop0.load(Ordering::Acquire) {
                sender0.step(Instant::now(), &mut batch);
                if !batch.is_empty() {
                    let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
                    w01.lock().unwrap().extend(items);
                } else {
                    thread::sleep(Duration::from_micros(25));
                }
            }
            sender0
        });

        let w10 = Arc::clone(&wire_1_to_0);
        let stop1 = Arc::clone(&stop_senders);
        let s1_handle = scope.spawn(move || {
            let mut batch = TcpWriteBatch::default();
            while !stop1.load(Ordering::Acquire) {
                sender1.step(Instant::now(), &mut batch);
                if !batch.is_empty() {
                    let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
                    w10.lock().unwrap().extend(items);
                } else {
                    thread::sleep(Duration::from_micros(25));
                }
            }
            sender1
        });

        let _ = node0.try_offer(1, Instant::now());
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let drain01: Vec<WireItem> = wire_0_to_1.lock().unwrap().drain(..).collect();
            let moved01 = !drain01.is_empty();
            for item in drain01 {
                match item {
                    WireItem::Message(b) => wrap1.deliver(1, b),
                    WireItem::Control(f) => node1.on_control_frame(0, f, Instant::now()),
                    _ => {}
                }
            }
            let drain10: Vec<WireItem> = wire_1_to_0.lock().unwrap().drain(..).collect();
            let moved10 = !drain10.is_empty();
            for item in drain10 {
                match item {
                    WireItem::Message(b) => wrap0.deliver(1, b),
                    WireItem::Control(f) => node0.on_control_frame(1, f, Instant::now()),
                    _ => {}
                }
            }
            let p0 = node0.poll_batch(Instant::now());
            let p1 = node1.poll_batch(Instant::now());
            if !switched_once
                && node0
                    .active_session(1)
                    .is_some_and(|s| s.state.load() == HandoverState::Up)
            {
                switched_once = true;
            }
            if switched_once && !closed_once && in1.len() > 40 {
                let _ = node0.close_active(1, Cause::PeerDown, Instant::now());
                closed_once = true;
            }
            if producers_done.load(Ordering::Acquire) == total_producers
                && in1.len() >= expected_total
            {
                break;
            }
            if !moved01 && !moved10 && p0 == 0 && p1 == 0 {
                thread::sleep(Duration::from_micros(50));
            }
        }

        for ph in p_handles {
            ph.join().unwrap();
        }
        stop_senders.store(true, Ordering::Release);
        let sender0 = s0_handle.join().unwrap();
        let sender1 = s1_handle.join().unwrap();
        drop(sender0);
        drop(sender1);
    });

    assert_eq!(
        in1.len(),
        expected_total,
        "switched_once={switched_once} closed_once={closed_once} w01_left={} w10_left={} n0={:?} n1={:?}",
        wire_0_to_1.lock().unwrap().len(),
        wire_1_to_0.lock().unwrap().len(),
        node0.active_session(1).map(|s| s.state.load()),
        node1.active_session(0).map(|s| s.state.load()),
    );
    let mut seen: BTreeMap<(u8, u64), Vec<u64>> = BTreeMap::new();
    for rec in in1.snapshot() {
        let pid = rec.seq >> 32;
        let seq = rec.seq & 0xFFFF_FFFF;
        seen.entry((rec.lane.as_u8(), pid)).or_default().push(seq);
    }
    let expected: Vec<u64> = (0..per_producer).collect();
    for lane in Lane::ALL {
        for pid in 0..producers_per_lane {
            assert_eq!(
                seen.get(&(lane.as_u8(), pid)).cloned().unwrap_or_default(),
                expected,
                "FIFO preserved for lane {lane:?} producer {pid}"
            );
        }
    }
    drop(wrap0);
    drop(wrap1);
    drop(shared0);
    drop(shared1);
    let _ = node0.stop(Instant::now());
    let _ = node1.stop(Instant::now());
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn one_thread_posts_on_each_pair() {
    let fabric = Fabric::new(105);
    fabric.set_record_sends(true);
    let mut cfg0 = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
    let mut cfg1 = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
    cfg0.entropy = Entropy::seeded(1050);
    cfg1.entropy = Entropy::seeded(1051);
    let in0 = RecordingInbound::new();
    let in1 = RecordingInbound::new();
    let mut node0 = Node::open(fabric.stand_in(), cfg0, in0.clone(), 4).unwrap();
    let mut node1 = Node::open(fabric.stand_in(), cfg1, in1.clone(), 4).unwrap();
    let (shared0, mut sender0) = node0.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    let (shared1, mut sender1) = node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let now = Instant::now();
    node0.set_tcp_out(1, true, 1, now);
    node0.set_tcp_in(1, true, 1, now);
    node1.set_tcp_out(0, true, 1, now);
    node1.set_tcp_in(0, true, 1, now);
    sender0.set_tcp_connection(true, 1);
    sender1.set_tcp_connection(true, 1);
    let wrap0 = node0.wrap_inbound(in0.clone());
    let wrap1 = node1.wrap_inbound(in1.clone());

    let done = Arc::new(AtomicBool::new(false));
    let w01: Arc<Mutex<VecDeque<WireItem>>> = Arc::new(Mutex::new(VecDeque::new()));
    let w10: Arc<Mutex<VecDeque<WireItem>>> = Arc::new(Mutex::new(VecDeque::new()));

    let (tid0, tid1, audit0, audit1) = thread::scope(|scope| {
        let d0 = Arc::clone(&done);
        let q01 = Arc::clone(&w01);
        let h0 = scope.spawn(move || {
            let my_tid = thread::current().id();
            let mut batch = TcpWriteBatch::default();
            while !d0.load(Ordering::Acquire) {
                sender0.step(Instant::now(), &mut batch);
                if !batch.is_empty() {
                    let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
                    q01.lock().unwrap().extend(items);
                } else {
                    thread::sleep(Duration::from_micros(25));
                }
            }
            let audits = Lane::ALL.map(|l| sender0.poster_audit(l));
            drop(sender0);
            (my_tid, audits)
        });

        let d1 = Arc::clone(&done);
        let q10 = Arc::clone(&w10);
        let h1 = scope.spawn(move || {
            let my_tid = thread::current().id();
            let mut batch = TcpWriteBatch::default();
            while !d1.load(Ordering::Acquire) {
                sender1.step(Instant::now(), &mut batch);
                if !batch.is_empty() {
                    let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
                    q10.lock().unwrap().extend(items);
                } else {
                    thread::sleep(Duration::from_micros(25));
                }
            }
            let audits = Lane::ALL.map(|l| sender1.poster_audit(l));
            drop(sender1);
            (my_tid, audits)
        });

        let _ = node0.try_offer(1, Instant::now());
        let mut sent = false;
        let per_lane = 24u64;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let drain01: Vec<WireItem> = w01.lock().unwrap().drain(..).collect();
            let moved01 = !drain01.is_empty();
            for item in drain01 {
                match item {
                    WireItem::Message(b) => wrap1.deliver(1, b),
                    WireItem::Control(f) => node1.on_control_frame(0, f, Instant::now()),
                    _ => {}
                }
            }
            let drain10: Vec<WireItem> = w10.lock().unwrap().drain(..).collect();
            let moved10 = !drain10.is_empty();
            for item in drain10 {
                match item {
                    WireItem::Message(b) => wrap0.deliver(1, b),
                    WireItem::Control(f) => node0.on_control_frame(1, f, Instant::now()),
                    _ => {}
                }
            }
            let p0 = node0.poll_batch(Instant::now());
            let p1 = node1.poll_batch(Instant::now());
            if !sent
                && node0.active_session(1).is_some_and(|s| {
                    s.state.load() == HandoverState::Up
                        && Lane::ALL.iter().all(|&l| s.is_gate_open(l))
                })
                && node1.active_session(0).is_some_and(|s| {
                    s.state.load() == HandoverState::Up
                        && Lane::ALL.iter().all(|&l| s.is_gate_open(l))
                })
            {
                for lane in Lane::ALL {
                    for seq in 0..per_lane {
                        assert!(shared0.queues().try_send(
                            1,
                            make_msg(lane, 0, 0, seq, 20_000),
                            Instant::now()
                        ));
                        assert!(shared1.queues().try_send(
                            1,
                            make_msg(lane, 0, 1, seq, 20_000),
                            Instant::now()
                        ));
                    }
                }
                sent = true;
            }
            if sent && in0.len() == (per_lane as usize) * 3 && in1.len() == (per_lane as usize) * 3
            {
                break;
            }
            if !moved01 && !moved10 && p0 == 0 && p1 == 0 {
                thread::sleep(Duration::from_micros(50));
            }
        }
        done.store(true, Ordering::Release);
        let (t0, a0) = h0.join().unwrap();
        let (t1, a1) = h1.join().unwrap();
        assert!(
            sent,
            "both nodes must reach Up and exchange RDMA data (n0={:?}, n1={:?}, w01={}, w10={})",
            node0.active_session(1).map(|s| s.state.load()),
            node1.active_session(0).map(|s| s.state.load()),
            w01.lock().unwrap().len(),
            w10.lock().unwrap().len(),
        );
        assert_eq!(in0.len(), (per_lane as usize) * 3);
        assert_eq!(in1.len(), (per_lane as usize) * 3);
        (t0, t1, a0, a1)
    });

    assert_ne!(tid0, thread::current().id());
    assert_ne!(tid1, thread::current().id());
    for idx in 0..3 {
        assert_eq!(audit0[idx].0, Some(tid0));
        assert!(audit0[idx].1 > 0);
        assert!(
            !audit0[idx].2,
            "zero multi-thread posts on node 0 lane {idx}"
        );
        assert_eq!(audit1[idx].0, Some(tid1));
        assert!(audit1[idx].1 > 0);
        assert!(
            !audit1[idx].2,
            "zero multi-thread posts on node 1 lane {idx}"
        );
    }

    // Verify every recorded SEND per queue pair carries consecutive numbers 0, 1, 2, ...
    let mut next_by_qp: BTreeMap<u32, u64> = BTreeMap::new();
    for rec in fabric.recorded_sends() {
        let head: [u8; 32] = rec.bytes[..32].try_into().unwrap();
        let decoded = Header::decode(&head);
        let expected = next_by_qp.entry(rec.from_qp).or_insert(0);
        assert_eq!(
            decoded.send_number, *expected,
            "non-monotonic SEND number on qp {}",
            rec.from_qp
        );
        *expected += 1;
    }
    assert_eq!(next_by_qp.len(), 6, "all 6 directional queue pairs posted");

    drop(wrap0);
    drop(wrap1);
    drop(shared0);
    drop(shared1);
    let _ = node0.stop(Instant::now());
    let _ = node1.stop(Instant::now());
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn a_dead_peer_loses_its_in_flight_messages_and_doubles_none() {
    let mut h = PairHarness::new(106);
    let sid = h.bring_up();
    h.pump_many(6);

    // Deliver 0..3 on RDMA, then post 3..7 without letting node 1 ever send Down.
    for seq in 0..3u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.pump_many(6);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1, 2]);

    for seq in 3..7u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::QueuePairError, h.now);
    h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Holding(sid));
    // Drop node 0's outbound Down so the dead peer never answers.
    h.tcp_0_to_1.clear();

    // Enqueue post-close messages 7..10 that must survive and flow on TCP after timeout.
    for seq in 7..10u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 64));
    }

    // Wait past the 100 ms hand-over bound.
    h.now += HANDOVER_BOUND + Duration::from_millis(1);
    h.node0.tick(h.now);
    h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    assert_eq!(h.sender0.resend_runs(), 0);
    let counters = h.node0.stats(h.now).counters;
    assert_eq!(counters.rdma_resent, 0);
    assert!(counters.rdma_lost >= 4, "in-flight messages accounted lost");

    // Simulate node 1 reading only the post-timeout TCP messages (no RDMA resend).
    while h.deliver_one_0_to_1().is_some() {}
    let got = h.in1.lane_seqs(0, Lane::Protocol);
    // Strictly increasing, no duplicates, contains 0..3 and 7..10.
    for w in got.windows(2) {
        assert!(
            w[0] < w[1],
            "strictly increasing without duplicates: {got:?}"
        );
    }
    assert!(
        got.ends_with(&[7, 8, 9]),
        "post-close TCP messages arrived: {got:?}"
    );
    h.stop_and_assert_clean();
}

#[test]
fn a_restarted_peer_gets_nothing_resent() {
    let mut h = PairHarness::new(107);
    let sid = h.bring_up();
    h.pump_many(6);

    for seq in 0..5u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    let emitted = h.step_sender0();
    assert!(emitted.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::Down {
            session_id,
            unknown: false,
            ..
        }) if *session_id == sid
    )));

    // Replace node 1 with a freshly restarted instance that has no memory of `sid`.
    let mut cfg_fresh = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
    cfg_fresh.entropy = Entropy::seeded(9999);
    let fresh_in = RecordingInbound::new();
    let mut fresh_node1 = Node::open(h.fabric.stand_in(), cfg_fresh, fresh_in.clone(), 4).unwrap();
    let (_fresh_shared1, mut fresh_sender1) =
        fresh_node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    fresh_node1.set_tcp_out(0, true, 1, h.now);
    fresh_node1.set_tcp_in(0, true, 1, h.now);
    fresh_sender1.set_tcp_connection(true, 1);

    fresh_node1.on_control_frame(
        0,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [0; 3],
        },
        h.now,
    );
    let mut reply_batch = TcpWriteBatch::default();
    fresh_sender1.step(h.now, &mut reply_batch);
    let reply_items = parse_tcp_wire(&reply_batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
    let unknown_down = reply_items
        .into_iter()
        .find_map(|w| match w {
            WireItem::Control(f @ ControlFrame::Down { unknown: true, .. }) => Some(f),
            _ => None,
        })
        .expect("restarted peer replies with unknown Down");

    h.node0.on_control_frame(1, unknown_down, h.now);
    h.tcp_0_to_1.clear();
    let after = h.step_sender0();
    assert!(
        after.iter().all(|w| !matches!(w, WireItem::Message(_))),
        "nothing resent to restarted peer"
    );
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    assert_eq!(h.sender0.resend_runs(), 0);
    let closing = h.node0.closing_session(1).unwrap();
    assert!(closing.state.is_peer_unknown());
    let stats = h.node0.stats(h.now).counters;
    assert_eq!(stats.rdma_resent, 0);
    assert_eq!(stats.rdma_lost, 5);
    assert!(stats.cause_count(Cause::PeerRestarted) >= 1);

    drop(fresh_sender1);
    let _ = fresh_node1.stop(h.now);
    h.stop_and_assert_clean();
}

#[test]
fn a_message_over_tcp_closes_the_rdma_side_first() {
    let mut h = PairHarness::new(108);
    let sid = h.bring_up();
    h.pump_many(6);

    // Keep-alive and unknown/node frames on TCP do NOT trigger close.
    let mut raw = Vec::new();
    raw.extend_from_slice(&0u32.to_le_bytes()); // keep-alive
    ControlFrame::Ping {
        session_id: sid,
        seq: 7,
        go: false,
        payload: vec![1, 2, 3],
    }
    .encode_wire(&mut raw);
    let parsed = parse_tcp_wire(&raw, DEFAULT_MAX_MESSAGE, true).unwrap();
    assert!(matches!(parsed[0], WireItem::KeepAlive));
    assert!(matches!(
        parsed[1],
        WireItem::Control(ControlFrame::Ping { .. })
    ));
    for item in parsed {
        if let WireItem::Control(frame) = item {
            h.node1.on_control_frame(0, frame, h.now);
        }
    }
    assert_eq!(
        h.node1.active_session(0).unwrap().state.load(),
        HandoverState::Up
    );

    // Deliver two RDMA protocol messages so delivered[Protocol] == 2.
    for seq in 0..2u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 64));
    }
    h.pump_many(4);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1]);

    // Build an InboundWrap with an explicit hook logging the close BEFORE inner deliver.
    let log_in = RecordingInbound::new();
    let log_for_hook = Arc::clone(&log_in);
    let shared1 = Arc::clone(&h.shared1);
    let wrap = InboundWrap::new(
        log_in.clone(),
        Arc::clone(h.node1.peer_gates()),
        Arc::new(move |peer, closed_sid, delivered| {
            log_for_hook.record_event(format!(
                "close:{peer}:{closed_sid}:{},{},{}",
                delivered[0], delivered[1], delivered[2]
            ));
            shared1.queue_control(ControlFrame::Down {
                session_id: closed_sid,
                unknown: false,
                delivered,
            });
            shared1.ask().set(AskWord::FALL_BACK_ALL);
        }),
    );

    // Now simulate a partition message arriving over TCP on the open Protocol lane.
    let tcp_msg = make_msg(Lane::Protocol, 0, 0, 99, 16);
    wrap.deliver(1, tcp_msg);

    let events = log_in.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], format!("close:0:{sid}:2,0,0"));
    assert_eq!(events[1], "deliver:0:Protocol:99");
    assert!(
        h.node1
            .active_session(0)
            .unwrap()
            .state
            .is_closed_or_later()
    );

    // A closed-gate lane must NOT acquire recv_lock on TCP arrival.
    let handle = h.node1.active_session(0).unwrap();
    let before_locks = handle.recv_lock_acquisitions();
    wrap.deliver(1, make_msg(Lane::Control, 0, 0, 100, 16));
    assert_eq!(handle.recv_lock_acquisitions(), before_locks);

    drop(wrap);
    h.stop_and_assert_clean();
}

#[test]
fn a_lost_switch_is_repeated_until_credit_arrives() {
    let mut h = PairHarness::new(109);
    let sid = h.node0.try_offer(1, h.now).unwrap();

    // Advance until node 0 promotes to Up and writes its first Switch frames.
    let mut dropped_first_proto_switch = false;
    for _ in 0..32 {
        let items0 = h.step_sender0();
        let _ = h.step_sender1();
        if !dropped_first_proto_switch
            && items0.iter().any(|w| {
                matches!(
                    w,
                    WireItem::Control(ControlFrame::Switch {
                        lane: Lane::Protocol,
                        ..
                    })
                )
            })
        {
            // Drop ONLY the first Switch for Protocol from tcp_0_to_1.
            let mut filtered = VecDeque::new();
            for entry in h.tcp_0_to_1.drain(..) {
                if !dropped_first_proto_switch
                    && matches!(
                        entry.item,
                        WireItem::Control(ControlFrame::Switch {
                            session_id,
                            lane: Lane::Protocol,
                        }) if session_id == sid
                    )
                {
                    dropped_first_proto_switch = true;
                    continue;
                }
                filtered.push_back(entry);
            }
            h.tcp_0_to_1 = filtered;
            while h.deliver_one_0_to_1().is_some() {}
            while h.deliver_one_1_to_0().is_some() {}
            h.node0.poll_batch(h.now);
            h.node1.poll_batch(h.now);
            break;
        }
        while h.deliver_one_0_to_1().is_some() {}
        while h.deliver_one_1_to_0().is_some() {}
        h.node0.poll_batch(h.now);
        h.node1.poll_batch(h.now);
    }
    assert!(dropped_first_proto_switch);
    assert!(
        !h.node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    let written_before = h.sender0.switches_written(Lane::Protocol);

    // Before 20 ms elapses, no repeat Switch is written.
    h.now += REPEAT_INTERVAL - Duration::from_millis(1);
    h.step_sender0();
    assert_eq!(h.sender0.switches_written(Lane::Protocol), written_before);

    // At 20 ms, a repeat Switch IS written (and we hold it once more to prove another repeat).
    h.now += Duration::from_millis(1);
    h.step_sender0();
    assert_eq!(
        h.sender0.switches_written(Lane::Protocol),
        written_before + 1
    );

    // Deliver the repeated Switch to node 1; node 1 opens the gate and posts a
    // gate-open credit-only fragment even though the lane is completely idle.
    while h.deliver_one_0_to_1().is_some() {}
    assert!(
        h.node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    h.step_sender1();
    h.node0.poll_batch(h.now);
    h.step_sender0();
    let written_after_ack = h.sender0.switches_written(Lane::Protocol);

    // Advance well past REPEAT_INTERVAL: Switch repeats have stopped on the idle lane!
    h.now += REPEAT_INTERVAL * 5;
    h.step_sender0();
    assert_eq!(
        h.sender0.switches_written(Lane::Protocol),
        written_after_ack
    );
    h.stop_and_assert_clean();
}

// ============================================================================
// Shutdown and membership change
// ============================================================================

#[test]
fn stop_ends_sessions_and_frees_buffers() {
    let mut h = PairHarness::new(113);
    h.bring_up();
    assert!(h.fabric.mapped_regions() > 0);
    assert!(h.fabric.posted_receive_count() > 0);
    for lane in Lane::ALL {
        assert!(h.send_from_0(lane, 0, 0, 128));
    }
    h.pump_many(6);
    assert_eq!(h.in1.len(), 3);
    h.stop_and_assert_clean();
}

#[test]
fn membership_change_ends_the_session() {
    let mut h = PairHarness::new(114);
    let sid = h.bring_up();
    h.pump_many(4);
    assert!(h.send_from_0(Lane::Protocol, 0, 0, 128));
    h.node0.remove_peer(1, h.now);
    let items = h.step_sender0();
    assert!(items.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::Down { session_id, .. }) if *session_id == sid
    )));
    assert!(h.node0.active_session(1).is_none());
    assert!(h.node0.peer_gates().get(1).is_none());
    assert!(
        h.node0
            .stats(h.now)
            .counters
            .cause_count(Cause::MembershipRemoved)
            >= 1
    );
    h.stop_and_assert_clean();
}

// ============================================================================
// Traffic lane isolation and asymmetric transport state
// ============================================================================

#[test]
fn a_protocol_frame_is_not_held_behind_bulk() {
    let mut h = PairHarness::new(115);
    h.bring_up();
    h.pump_many(6);

    // Set protocol QP as priority QP on node 1's completion queue.
    let proto_qp_on_1 = h.node1.active_session(0).unwrap().postings[Lane::Protocol.index()].qp_num;
    {
        let owner1 = h.node1.owner().lock().unwrap();
        h.fabric.set_priority_qp(owner1.cq(), Some(proto_qp_on_1));
    }

    // Flood 32 exact full bulk fragments (1 MiB) before sending 1 protocol message.
    // Poll only node 0's local signaled SEND completions so setup probe/answer
    // send buffers return to its free list while node 1 still holds back credits.
    for seq in 0..32u64 {
        assert!(h.send_from_0(Lane::Bulk, 0, seq, FULL_UNSEALED_EXTRA));
    }
    h.step_sender0();
    h.node0.poll_batch(h.now);
    h.step_sender0();
    assert_eq!(h.sender0.outstanding(Lane::Bulk), 32);

    assert!(h.send_from_0(Lane::Protocol, 0, 777, 64));
    h.step_sender0();

    // A single poll_batch (POLL_BATCH = 16) delivers the protocol message ahead of
    // the full 32-fragment bulk backlog!
    h.node1.poll_batch(h.now);
    let proto_seqs = h.in1.lane_seqs(0, Lane::Protocol);
    let bulk_seqs = h.in1.lane_seqs(0, Lane::Bulk);
    assert_eq!(proto_seqs, vec![777]);
    assert!(
        bulk_seqs.len() < 32,
        "protocol arrived before all 32 bulk drained"
    );

    // Clear priority and drain remaining bulk.
    {
        let owner1 = h.node1.owner().lock().unwrap();
        h.fabric.set_priority_qp(owner1.cq(), None);
    }
    h.pump_many(20);
    assert_eq!(h.in1.lane_seqs(0, Lane::Bulk).len(), 32);
    h.stop_and_assert_clean();

    // Asymmetric check: protocol on RDMA while bulk remains on TCP (gate not yet opened).
    let mut asym = PairHarness::new(116);
    let _ = asym.node0.try_offer(1, asym.now).unwrap();
    let mut withheld_bulk_switch: Vec<WireEntry> = Vec::new();
    for _ in 0..32 {
        asym.step_sender0();
        asym.step_sender1();
        while let Some(entry) = asym.tcp_0_to_1.pop_front() {
            if matches!(
                entry.item,
                WireItem::Control(ControlFrame::Switch {
                    lane: Lane::Bulk,
                    ..
                })
            ) {
                withheld_bulk_switch.push(entry);
                continue;
            }
            match &entry.item {
                WireItem::Message(b) => asym.wrap1.deliver(entry.version, b.clone()),
                WireItem::Control(f) => asym.node1.on_control_frame(0, f.clone(), asym.now),
                _ => {}
            }
        }
        while asym.deliver_one_1_to_0().is_some() {}
        asym.node0.poll_batch(asym.now);
        asym.node1.poll_batch(asym.now);
        if asym
            .node1
            .active_session(0)
            .is_some_and(|s| s.is_gate_open(Lane::Protocol))
        {
            break;
        }
    }
    assert!(!withheld_bulk_switch.is_empty());
    assert!(
        asym.node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    assert!(
        !asym
            .node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Bulk)
    );

    // A TCP message arriving on closed-gate Bulk must NOT close RDMA Protocol.
    asym.wrap1.deliver(1, make_msg(Lane::Bulk, 0, 0, 50, 32));
    assert!(
        asym.node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    assert!(asym.send_from_0(Lane::Protocol, 0, 1, 32));
    asym.step_sender0();
    asym.node1.poll_batch(asym.now);
    assert_eq!(asym.in1.lane_seqs(0, Lane::Protocol), vec![1]);
    assert_eq!(asym.in1.lane_seqs(0, Lane::Bulk), vec![50]);
    asym.stop_and_assert_clean();
}

// ============================================================================
// Receive lock, exact Down counts, repeat Down, and TCP gate-close race
// ============================================================================

#[test]
fn a_down_counts_exactly_what_was_delivered() {
    // Part A: TWO active peer sessions (0 <-> 1 and 0 <-> 2) share node 0's CQ.
    // Deliver multiple fragments from BOTH peers in ONE poll_batch and assert
    // recv_lock is acquired ONCE per session for the entire batch!
    let fabric = Fabric::new(117);
    let mut cfg0 = NodeConfig::with_defaults(0, CLUSTER, 3, "sim0");
    let mut cfg1 = NodeConfig::with_defaults(1, CLUSTER, 3, "sim0");
    let mut cfg2 = NodeConfig::with_defaults(2, CLUSTER, 3, "sim0");
    cfg0.entropy = Entropy::seeded(1170);
    cfg1.entropy = Entropy::seeded(1171);
    cfg2.entropy = Entropy::seeded(1172);
    let in0 = RecordingInbound::new();
    let in1 = RecordingInbound::new();
    let in2 = RecordingInbound::new();
    let mut node0 = Node::open(fabric.stand_in(), cfg0, in0.clone(), 4).unwrap();
    let mut node1 = Node::open(fabric.stand_in(), cfg1, in1.clone(), 4).unwrap();
    let mut node2 = Node::open(fabric.stand_in(), cfg2, in2.clone(), 4).unwrap();

    let (sh01, mut s01) = node0.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    let (sh02, mut s02) = node0.add_peer(2, 1, Arc::new(Wake::new())).unwrap();
    let (sh10, mut s10) = node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let (sh20, mut s20) = node2.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let now = Instant::now();
    node0.set_tcp_out(1, true, 1, now);
    node0.set_tcp_in(1, true, 1, now);
    node0.set_tcp_out(2, true, 1, now);
    node0.set_tcp_in(2, true, 1, now);
    node1.set_tcp_out(0, true, 1, now);
    node1.set_tcp_in(0, true, 1, now);
    node2.set_tcp_out(0, true, 1, now);
    node2.set_tcp_in(0, true, 1, now);
    s01.set_tcp_connection(true, 1);
    s02.set_tcp_connection(true, 1);
    s10.set_tcp_connection(true, 1);
    s20.set_tcp_connection(true, 1);

    let _ = node0.try_offer(1, now).unwrap();
    let _ = node0.try_offer(2, now).unwrap();
    let mut b = TcpWriteBatch::default();
    for _ in 0..32 {
        s01.step(now, &mut b);
        for item in parse_tcp_wire(&b.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                node1.on_control_frame(0, f, now);
            }
        }
        s02.step(now, &mut b);
        for item in parse_tcp_wire(&b.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                node2.on_control_frame(0, f, now);
            }
        }
        s10.step(now, &mut b);
        for item in parse_tcp_wire(&b.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                node0.on_control_frame(1, f, now);
            }
        }
        s20.step(now, &mut b);
        for item in parse_tcp_wire(&b.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                node0.on_control_frame(2, f, now);
            }
        }
        node0.poll_batch(now);
        node1.poll_batch(now);
        node2.poll_batch(now);
    }

    let handle1 = node0.active_session(1).unwrap();
    let handle2 = node0.active_session(2).unwrap();
    assert!(handle1.is_gate_open(Lane::Protocol));
    assert!(handle2.is_gate_open(Lane::Protocol));

    // Queue 4 separate exact full fragments from peer 1 and 4 from peer 2 (8 total <= POLL_BATCH=16).
    for seq in 0..4u64 {
        assert!(sh10.queues().try_send(
            1,
            make_msg(Lane::Protocol, 0, 1, seq, FULL_UNSEALED_EXTRA),
            now
        ));
        assert!(sh20.queues().try_send(
            1,
            make_msg(Lane::Protocol, 0, 2, seq, FULL_UNSEALED_EXTRA),
            now
        ));
    }
    s10.step(now, &mut b);
    s20.step(now, &mut b);

    let locks1_before = handle1.recv_lock_acquisitions();
    let locks2_before = handle2.recv_lock_acquisitions();
    let polled = node0.poll_batch(now);
    assert!(polled >= 8);
    assert_eq!(in0.lane_seqs(1, Lane::Protocol), vec![0, 1, 2, 3]);
    assert_eq!(in0.lane_seqs(2, Lane::Protocol), vec![0, 1, 2, 3]);
    assert_eq!(
        handle1.recv_lock_acquisitions() - locks1_before,
        1,
        "receive lock taken once for peer 1 in the batch"
    );
    assert_eq!(
        handle2.recv_lock_acquisitions() - locks2_before,
        1,
        "receive lock taken once for peer 2 in the batch"
    );

    // Part B: Close peer 1's session mid-stream and verify Down carries exact delivered counts.
    let close_res = node0.close_active(1, Cause::PeerDown, now).unwrap();
    assert_eq!(close_res.delivered, [4, 0, 0]);
    s01.step(now, &mut b);
    let items = parse_tcp_wire(&b.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
    assert!(items.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::Down {
            unknown: false,
            delivered: [4, 0, 0],
            ..
        })
    )));

    drop(s01);
    drop(s02);
    drop(s10);
    drop(s20);
    drop(sh01);
    drop(sh02);
    drop(sh10);
    drop(sh20);
    let _ = node0.stop(now);
    let _ = node1.stop(now);
    let _ = node2.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn nothing_is_delivered_after_the_close() {
    let mut h = PairHarness::new(118);
    h.bring_up();
    h.pump_many(6);

    for seq in 0..3u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    // Deliver first 2? Poll all 3 first, then post 3 more and close BEFORE polling.
    h.node1.poll_batch(h.now);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1, 2]);

    for seq in 3..7u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();

    let closed = h.node1.close_active(0, Cause::PeerDown, h.now).unwrap();
    assert_eq!(closed.delivered, [3, 0, 0]);
    // Poll node 1 repeatedly: none of 3..7 may be delivered over RDMA after close.
    for _ in 0..6 {
        h.node1.poll_batch(h.now);
    }
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1, 2]);
    h.stop_and_assert_clean();
}

#[test]
fn a_repeated_down_resends_nothing_more() {
    let mut h = PairHarness::new(119);
    let sid = h.bring_up();
    h.pump_many(6);

    for seq in 0..6u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    h.tcp_0_to_1.clear();

    // First Down reports 2 delivered -> resends 2, 3, 4, 5 (4 messages).
    let down = ControlFrame::Down {
        session_id: sid,
        unknown: false,
        delivered: [2, 0, 0],
    };
    h.node0.on_control_frame(1, down.clone(), h.now);
    let first_write = h.step_sender0();
    let resent_seqs: Vec<u64> = first_write
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    assert_eq!(resent_seqs, vec![2, 3, 4, 5]);
    assert_eq!(h.sender0.resend_runs(), 1);
    assert_eq!(h.node0.stats(h.now).counters.rdma_resent, 4);

    // Repeat the exact same Down twice more: zero extra resends!
    h.node0.on_control_frame(1, down.clone(), h.now);
    let second = h.step_sender0();
    assert!(second.iter().all(|w| !matches!(w, WireItem::Message(_))));
    h.node0.on_control_frame(1, down, h.now);
    let third = h.step_sender0();
    assert!(third.iter().all(|w| !matches!(w, WireItem::Message(_))));
    assert_eq!(h.sender0.resend_runs(), 1);
    assert_eq!(h.node0.stats(h.now).counters.rdma_resent, 4);
    assert_eq!(h.node0.stats(h.now).counters.late_downs, 0);
    h.stop_and_assert_clean();
}

#[test]
fn step_six_closes_under_the_lock() {
    // Race concurrent RDMA deliver_batch against TCP InboundWrap::deliver across
    // 25 rounds and assert every round closes atomically under recv_lock with
    // zero RDMA deliveries after the TCP message.
    for round in 0..25u64 {
        let mut h = PairHarness::with_configs(120 + round, |c0, c1| {
            c0.shapes = SMALL_SHAPES;
            c1.shapes = SMALL_SHAPES;
        });
        let sid = h.bring_up();
        h.pump_many(6);

        let tcp_seq = 10_000 + round;
        for seq in 0..4u64 {
            assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
        }
        h.step_sender0();

        let hook_delivered = Arc::new(Mutex::new(None::<[u64; 3]>));
        let hd = Arc::clone(&hook_delivered);
        let wrap = InboundWrap::new(
            h.in1.clone(),
            Arc::clone(h.node1.peer_gates()),
            Arc::new(move |_peer, closed_sid, delivered| {
                assert_eq!(closed_sid, sid);
                *hd.lock().unwrap() = Some(delivered);
            }),
        );

        let now = h.now;
        thread::scope(|scope| {
            let t_tcp = scope.spawn(|| {
                if round.is_multiple_of(2) {
                    thread::yield_now();
                }
                wrap.deliver(1, make_msg(Lane::Protocol, 0, 0, tcp_seq, 32));
            });
            h.node1.poll_batch(now);
            t_tcp.join().unwrap();
        });

        let seqs = h.in1.lane_seqs(0, Lane::Protocol);
        let tcp_pos = seqs
            .iter()
            .position(|&s| s == tcp_seq)
            .expect("TCP message delivered");
        assert_eq!(
            tcp_pos,
            seqs.len() - 1,
            "round {round}: no RDMA delivery allowed after TCP message closed the session: {seqs:?}"
        );
        let reported = hook_delivered.lock().unwrap().expect("hook fired");
        assert_eq!(
            reported[Lane::Protocol.index()],
            tcp_pos as u64,
            "round {round}: Down count matches exact RDMA deliveries prior to TCP message"
        );
        drop(wrap);
        h.stop_and_assert_clean();
    }
}

// ============================================================================
// Connection binding, hijack resistance, and probe authentication
// ============================================================================

#[test]
fn an_offer_from_a_host_not_at_the_record_gets_no_session() {
    let mut h = PairHarness::new(121);
    let bogus_sid = 0xDEAD_BEEF_CAFE_0001u64;
    let impostor_nonce_a = [0xAAu8; 16];

    // Impostor submits an Offer claiming to be replica 0 to node 1.
    let offer = OfferFrame {
        session_id: bogus_sid,
        link_layer: LinkLayer::InfiniBand,
        gid: [0; 16],
        lid: 1,
        active_mtu: 5,
        lanes: [
            LaneEndpoint {
                qp_num: 9001,
                psn: 1,
            },
            LaneEndpoint {
                qp_num: 9002,
                psn: 2,
            },
            LaneEndpoint {
                qp_num: 9003,
                psn: 3,
            },
        ],
        sealing: Sealing::Unable,
        software: false,
        nonce_a: impostor_nonce_a,
    };
    h.node1
        .on_control_frame(0, ControlFrame::Offer(offer), h.now);

    // Node 1 emits Accept ONLY over its dialled outbound connection to real node 0.
    let items_to_real_0 = h.step_sender1();
    let accept = items_to_real_0
        .iter()
        .find_map(|w| match w {
            WireItem::Control(ControlFrame::Accept(a)) => Some(*a),
            _ => None,
        })
        .expect("node 1 writes Accept on dialled link to real replica 0");
    assert_eq!(accept.session_id, bogus_sid);

    // Real node 0 never sent that Offer, so it ignores the Accept and counts it.
    h.node0
        .on_control_frame(1, ControlFrame::Accept(accept), h.now);
    assert_eq!(h.node0.stats(h.now).counters.accept_unknown_session, 1);
    assert!(h.node0.active_session(1).is_none());

    // Impostor never sees accept.nonce_b and sends an RDMA probe with a guessed nonce.
    let mut guessed_nonce_b = accept.nonce_b;
    guessed_nonce_b[0] ^= 0xFF;
    let payload = ProbePayload {
        nonce_a: impostor_nonce_a,
        nonce_b: guessed_nonce_b,
        cluster_id: CLUSTER,
        sender: 0,
        receiver: 1,
    };
    let mut writer = Writer::new(bogus_sid as u32, Lane::Protocol, false);
    let mut buf = [0u8; 128];
    let written = writer
        .write_probe(&payload.encode(), 0, &mut buf, None)
        .unwrap();
    let node1_proto_qp = h.node1.active_session(0).unwrap().postings[Lane::Protocol.index()].qp_num;
    assert!(h.fabric.inject_receive(
        node1_proto_qp,
        &buf[..written.len as usize],
        ReceiveSpec {
            byte_len: None,
            immediate: Some(written.immediate),
            status: 0,
            override_wr_id: None,
            override_qp_num: None,
        },
    ));
    h.node1.poll_batch(h.now);

    // Node 1 rejects the forged probe, closes the session, counts probe_missing_nonce,
    // and stays on TCP.
    assert!(h.node1.active_session(0).is_none());
    let stats1 = h.node1.stats(h.now);
    assert_eq!(stats1.counters.probe_missing_nonce, 1);
    assert_eq!(
        stats1.counters.cause_count(Cause::ProbeMissingAcceptNonce),
        1
    );
    assert_ne!(stats1.peers[0].state, PeerState::Rdma);
    h.stop_and_assert_clean();
}

#[test]
fn an_accept_for_an_unknown_session_is_ignored() {
    let mut h = PairHarness::new(122);
    let accept = AcceptFrame {
        session_id: 0x0123_4567_89AB_CDEF,
        link_layer: LinkLayer::InfiniBand,
        gid: [0; 16],
        lid: 2,
        active_mtu: 5,
        lanes: [
            LaneEndpoint { qp_num: 1, psn: 0 },
            LaneEndpoint { qp_num: 2, psn: 0 },
            LaneEndpoint { qp_num: 3, psn: 0 },
        ],
        sealed: false,
        nonce_b: [0x55u8; 16],
    };
    h.node0
        .on_control_frame(1, ControlFrame::Accept(accept), h.now);
    assert_eq!(h.node0.stats(h.now).counters.accept_unknown_session, 1);
    assert!(h.node0.active_session(1).is_none());
    h.stop_and_assert_clean();
}

#[test]
fn a_probe_without_the_accept_nonce_ends_the_attempt() {
    let mut h = PairHarness::new(123);
    let sid = h.node0.try_offer(1, h.now).unwrap();
    h.step_sender0();
    while h.deliver_one_0_to_1().is_some() {}
    let s1 = h.node1.active_session(0).expect("acceptor opened attempt");
    assert_eq!(s1.session_id, sid);

    // Inject a probe with the right nonce_a but an all-zero (missing) nonce_b.
    let bad_payload = ProbePayload {
        nonce_a: s1.nonce_a,
        nonce_b: [0u8; 16],
        cluster_id: CLUSTER,
        sender: 0,
        receiver: 1,
    };
    assert_ne!(s1.nonce_b(), Some([0u8; 16]));
    let mut writer = Writer::new(sid as u32, Lane::Protocol, false);
    let mut buf = [0u8; 128];
    let written = writer
        .write_probe(&bad_payload.encode(), 0, &mut buf, None)
        .unwrap();
    let qp = s1.postings[Lane::Protocol.index()].qp_num;
    assert!(h.fabric.inject_receive(
        qp,
        &buf[..written.len as usize],
        ReceiveSpec {
            byte_len: None,
            immediate: Some(written.immediate),
            status: 0,
            override_wr_id: None,
            override_qp_num: None,
        },
    ));
    h.node1.poll_batch(h.now);
    assert!(h.node1.active_session(0).is_none());
    assert_eq!(h.node1.stats(h.now).counters.probe_missing_nonce, 1);
    assert!(
        h.node1
            .stats(h.now)
            .counters
            .cause_count(Cause::ProbeMissingAcceptNonce)
            >= 1
    );
    h.stop_and_assert_clean();
}

// ============================================================================
// Sealing negotiation and strict SEND-number uniqueness
// ============================================================================

#[test]
fn sealed_if_either_side_requires_it() {
    let cases = [
        (Sealing::Required, Sealing::Able, true),
        (Sealing::Able, Sealing::Required, true),
        (Sealing::Required, Sealing::Required, true),
        (Sealing::Able, Sealing::Able, false),
    ];
    for (idx, (s0, s1, expect_sealed)) in cases.into_iter().enumerate() {
        let ledger = Arc::new(Mutex::new(SealLedger::default()));
        let k0 = TestKeys::new(64, Arc::clone(&ledger));
        let k1 = TestKeys::new(64, Arc::clone(&ledger));
        let mut h = PairHarness::with_configs(130 + idx as u64, |c0, c1| {
            c0.sealing = s0;
            c1.sealing = s1;
            c0.keys = Some(k0);
            c1.keys = Some(k1);
            c0.epoch_len = 64;
            c1.epoch_len = 64;
        });
        h.bring_up();
        assert_eq!(
            h.node0.active_session(1).unwrap().is_sealed(),
            expect_sealed,
            "case ({s0:?}, {s1:?}) on node 0"
        );
        assert_eq!(
            h.node1.active_session(0).unwrap().is_sealed(),
            expect_sealed,
            "case ({s0:?}, {s1:?}) on node 1"
        );
        for seq in 0..8u64 {
            assert!(h.send_from_0(Lane::Protocol, 0, seq, 512));
            assert!(h.send_from_1(Lane::Protocol, 0, seq, 512));
        }
        h.pump_many(12);
        assert_eq!(
            h.in1.lane_seqs(0, Lane::Protocol),
            (0..8).collect::<Vec<_>>()
        );
        assert_eq!(
            h.in0.lane_seqs(1, Lane::Protocol),
            (0..8).collect::<Vec<_>>()
        );
        let g = ledger.lock().unwrap();
        assert_eq!(g.duplicates, 0);
        if expect_sealed {
            assert!(!g.sealed.is_empty());
            assert!(g.opened > 0);
        } else {
            assert!(g.sealed.is_empty());
        }
        drop(g);
        h.stop_and_assert_clean();
    }
}

#[test]
fn required_against_unable_is_no() {
    for (idx, (s0, s1)) in [
        (Sealing::Required, Sealing::Unable),
        (Sealing::Unable, Sealing::Required),
    ]
    .into_iter()
    .enumerate()
    {
        let ledger = Arc::new(Mutex::new(SealLedger::default()));
        let k: Arc<dyn RdmaKeys> = TestKeys::new(64, Arc::clone(&ledger));
        let mut h = PairHarness::with_configs(140 + idx as u64, |c0, c1| {
            c0.sealing = s0;
            c1.sealing = s1;
            if s0 != Sealing::Unable {
                c0.keys = Some(Arc::clone(&k));
            }
            if s1 != Sealing::Unable {
                c1.keys = Some(Arc::clone(&k));
            }
        });
        let _ = h.node0.try_offer(1, h.now).unwrap();
        h.pump_many(10);
        assert!(h.node0.active_session(1).is_none());
        assert!(h.node1.active_session(0).is_none());
        assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
        assert_eq!(h.sender1.transport(Lane::Protocol), Transport::Tcp);
        assert!(
            h.node0.stats(h.now).counters.cause_count(Cause::CannotSeal) >= 1
                || h.node1.stats(h.now).counters.cause_count(Cause::CannotSeal) >= 1,
            "CannotSeal recorded for ({s0:?}, {s1:?})"
        );
        h.stop_and_assert_clean();
    }
}

#[test]
fn no_key_and_nonce_pair_repeats() {
    let ledger = Arc::new(Mutex::new(SealLedger::default()));
    let epoch_len = 64u64;
    let k0 = TestKeys::new(epoch_len, Arc::clone(&ledger));
    let k1 = TestKeys::new(epoch_len, Arc::clone(&ledger));
    let mut h = PairHarness::with_configs(150, |c0, c1| {
        c0.sealing = Sealing::Required;
        c1.sealing = Sealing::Required;
        c0.keys = Some(k0);
        c1.keys = Some(k1);
        c0.epoch_len = epoch_len;
        c1.epoch_len = epoch_len;
    });

    // Session 1: force known session_id and cross multiple 64-SEND key epochs.
    let reused_sid = 0xCAFE_BABE_1234_5678u64;
    assert_eq!(
        h.node0.try_offer_with_id(1, Some(reused_sid), h.now),
        Some(reused_sid)
    );
    for _ in 0..32 {
        h.pump_round();
        if h.sender0.transport(Lane::Protocol) == Transport::Rdma(reused_sid)
            && h.sender1.transport(Lane::Protocol) == Transport::Rdma(reused_sid)
        {
            break;
        }
    }
    assert_eq!(
        h.sender0.transport(Lane::Protocol),
        Transport::Rdma(reused_sid)
    );

    // Send 150 exact sealed full-fragment messages (crosses epochs 0, 1, 2).
    for seq in 0..150u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, FULL_SEALED_EXTRA));
        if seq.is_multiple_of(8) {
            h.pump_many(4);
        }
    }
    h.pump_many(40);
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Protocol),
        (0..150u64).collect::<Vec<_>>()
    );

    // Close session 1 and drain buffers.
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.pump_many(20);
    h.now += BACKOFF_MAX + Duration::from_secs(1);
    h.node0.drain_pairs(h.now);
    h.node1.drain_pairs(h.now);

    // Session 2: force the EXACT SAME session_id again; fresh nonces derive fresh keys!
    assert_eq!(
        h.node0.try_offer_with_id(1, Some(reused_sid), h.now),
        Some(reused_sid)
    );
    for _ in 0..32 {
        h.pump_round();
        if h.sender0.transport(Lane::Protocol) == Transport::Rdma(reused_sid)
            && h.sender1.transport(Lane::Protocol) == Transport::Rdma(reused_sid)
        {
            break;
        }
    }
    assert_eq!(
        h.sender0.transport(Lane::Protocol),
        Transport::Rdma(reused_sid)
    );
    for seq in 150..190u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
        if seq.is_multiple_of(8) {
            h.pump_many(4);
        }
    }
    h.pump_many(30);
    assert_eq!(
        h.in1.lane_seqs(0, Lane::Protocol),
        (0..190u64).collect::<Vec<_>>()
    );

    let g = ledger.lock().unwrap();
    assert_eq!(
        g.duplicates, 0,
        "no (key, epoch, send_number) ever repeated"
    );
    assert!(g.epochs_seen.contains(&0));
    assert!(g.epochs_seen.contains(&1));
    assert!(g.epochs_seen.contains(&2));
    assert!(g.sealed.len() >= 190);
    assert!(g.opened >= 190);
    drop(g);
    h.stop_and_assert_clean();
}

#[test]
fn a_failed_post_never_reuses_its_number() {
    let ledger = Arc::new(Mutex::new(SealLedger::default()));
    let k0 = TestKeys::new(64, Arc::clone(&ledger));
    let k1 = TestKeys::new(64, Arc::clone(&ledger));
    let mut h = PairHarness::with_configs(151, |c0, c1| {
        c0.sealing = Sealing::Required;
        c1.sealing = Sealing::Required;
        c0.keys = Some(k0);
        c1.keys = Some(k1);
        c0.epoch_len = 64;
        c1.epoch_len = 64;
    });
    h.bring_up();
    h.pump_many(6);

    assert!(h.send_from_0(Lane::Protocol, 0, 0, 28_000));
    h.pump_many(4);

    // Force next post_send to fail ambiguously (post_lost / send_fails_at = Some(0)).
    h.fabric.with_faults(|f| f.send_fails_at = Some(0));
    assert!(h.send_from_0(Lane::Protocol, 0, 1, 28_000));
    h.step_sender0();
    h.fabric.with_faults(|f| f.send_fails_at = None);

    // Sender moved out of RDMA and closed/cleared its writer without reusing the failed SEND number.
    assert!(matches!(
        h.sender0.transport(Lane::Protocol),
        Transport::Holding(_) | Transport::Tcp
    ));
    assert!(
        h.sender0.is_writer_closed(Lane::Protocol)
            || h.sender0.next_send_number(Lane::Protocol).is_none()
    );

    // Message 1 still arrives once over TCP via resend block after Down exchanges.
    h.pump_many(24);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1]);
    assert_eq!(ledger.lock().unwrap().duplicates, 0);
    h.stop_and_assert_clean();
}

// ============================================================================
// Wire compatibility, InboundWrap forwarding, and stale peer versions
// ============================================================================

#[test]
fn an_older_node_skips_kind_five_and_the_peer_stays_on_tcp() {
    let mut h = PairHarness::new(160);
    let _ = h.node0.try_offer(1, h.now).unwrap();
    assert!(h.send_from_0(Lane::Protocol, 0, 0, 40));
    assert!(h.send_from_0(Lane::Protocol, 0, 1, 40));

    let mut batch = TcpWriteBatch::default();
    h.sender0.step(h.now, &mut batch);
    let older_view = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, false).unwrap();
    let skipped = older_view
        .iter()
        .filter(|w| matches!(w, WireItem::SkippedNodeFrame))
        .count();
    let msgs: Vec<u64> = older_view
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    assert_eq!(skipped, 1, "older node skips Offer frame by length");
    assert_eq!(msgs, vec![0, 1], "partition messages remain intact");

    // Without Accept, Offer expires after SETUP_TIMEOUT (2 s) and peer stays on TCP.
    h.now += SETUP_TIMEOUT;
    h.node0.tick(h.now);
    assert!(h.node0.active_session(1).is_none());
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    assert!(
        h.node0
            .stats(h.now)
            .counters
            .cause_count(Cause::SetupTimedOut)
            >= 1
    );

    // Unknown sub-kind is skipped and counted without closing a session.
    h.node0
        .on_decoded_control(1, Decoded::UnknownSubKind(99), h.now);
    assert_eq!(h.node0.stats(h.now).counters.unknown_sub_kinds, 1);
    h.stop_and_assert_clean();
}

#[test]
fn the_wrap_forwards_every_method() {
    let expected_placement = KeyPlacement {
        partitions: 16,
        fingerprint: 0x0102_0304_0506_0708,
        rule: zr_core::PartitionRule::WholeKey,
    };
    let inner = RecordingInbound::with_placement(expected_placement);
    let gates = Arc::new(PeerGates::new(4));
    let wrap = InboundWrap::new(inner.clone(), gates, Arc::new(|_, _, _| {}));

    assert_eq!(wrap.placement(), expected_placement);
    wrap.peer_refused("mismatched placement".to_owned());
    assert_eq!(inner.refusals(), vec!["mismatched placement".to_owned()]);
    let msg = make_msg(Lane::Protocol, 2, 1, 55, 12);
    wrap.deliver(2, msg.clone());
    let recs = inner.snapshot();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].version, 2);
    assert_eq!(recs[0].bytes, msg);
}

#[test]
fn stale_versions_are_dropped_on_rdma_as_on_tcp() {
    let mut h = PairHarness::new(161);
    h.v0_to_1 = 2;
    h.node0.set_tcp_out(1, true, 2, h.now);
    h.node1.set_tcp_in(0, true, 2, h.now);
    h.sender0.set_tcp_connection(true, 2);
    let sid = h.bring_up();
    h.pump_many(6);

    // Enqueue version 1 (stale) and version 2 (current) while on RDMA.
    assert!(
        h.shared0
            .queues()
            .try_send(1, make_msg(Lane::Protocol, 0, 0, 10, 64), h.now)
    );
    assert!(
        h.shared0
            .queues()
            .try_send(2, make_msg(Lane::Protocol, 0, 0, 11, 64), h.now)
    );
    h.pump_many(8);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![11]);
    assert_eq!(h.in1.snapshot()[0].version, 2);
    assert_eq!(h.node0.stats(h.now).counters.stale_versions, 1);

    // Post version-2 messages 12 and 13 over RDMA, close, reconnect TCP at version 3,
    // and deliver Down so the resend block drops stale version-2 messages on TCP too.
    assert!(
        h.shared0
            .queues()
            .try_send(2, make_msg(Lane::Protocol, 0, 0, 12, 28_000), h.now)
    );
    assert!(
        h.shared0
            .queues()
            .try_send(2, make_msg(Lane::Protocol, 0, 0, 13, 28_000), h.now)
    );
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    h.v0_to_1 = 3;
    h.sender0.set_tcp_connection(true, 3);
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [1, 0, 0],
        },
        h.now,
    );
    h.tcp_0_to_1.clear();
    let emitted = h.step_sender0();
    assert!(emitted.iter().all(|w| !matches!(w, WireItem::Message(_))));
    assert_eq!(h.node0.stats(h.now).counters.stale_versions, 3);
    h.stop_and_assert_clean();
}

// ============================================================================
// Resend block outside class queue limits and class turn ordering
// ============================================================================

#[test]
fn a_fallback_with_b_packed_fragments_in_flight_on_each_lane_drops_nothing() {
    let limits = ClassLimits {
        protocol_messages: 32,
        protocol_bytes: 64 * 1024 * 1024,
        control_messages: 24,
        control_bytes: 2 * 1024 * 1024,
        control_floor_bytes: 64 * 1024,
        bulk_messages: 32,
        bulk_bytes: 2 * 1024 * 1024,
        bulk_floor_bytes: 256 * 1024,
        floor_wait: Duration::from_millis(50),
    };
    let mut h = PairHarness::with_configs(170, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
        c0.class_limits = limits;
        c1.class_limits = limits;
    });
    h.bring_up();
    h.pump_many(6);

    // Pack multiple messages per fragment until every lane hits B = 4 outstanding fragments.
    let mut sent = [0u64; 3];
    for lane in Lane::ALL {
        let idx = lane.index();
        while h.sender0.outstanding(lane) < u64::from(SMALL_SHAPES[idx].send) {
            for _ in 0..4 {
                assert!(h.send_from_0(lane, 0, sent[idx], 7_500));
                sent[idx] += 1;
            }
            h.step_sender0();
        }
    }

    // Now fill every class queue Q(L) to 100% of its max_messages limit!
    for lane in Lane::ALL {
        let idx = lane.index();
        while h.shared0.queues().len(lane) < limits.max_messages(lane) {
            assert!(h.send_from_0(lane, 0, sent[idx], 64));
            sent[idx] += 1;
        }
        assert_eq!(h.shared0.queues().len(lane), limits.max_messages(lane));
    }
    let dropped_before = Lane::ALL.map(|l| h.shared0.queues().dropped(l));

    // Close and exchange Down while every class queue is completely full.
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    for _ in 0..80 {
        h.pump_round();
        let total_expected: usize = sent.iter().map(|&n| n as usize).sum();
        if h.in1.len() == total_expected {
            break;
        }
    }

    for lane in Lane::ALL {
        let idx = lane.index();
        assert_eq!(
            h.shared0.queues().dropped(lane),
            dropped_before[idx],
            "resend block must never cause drops in full Q({lane:?})"
        );
        assert_eq!(
            h.in1.lane_seqs(0, lane),
            (0..sent[idx]).collect::<Vec<_>>(),
            "zero lost or duplicated messages on {lane:?}"
        );
    }
    h.stop_and_assert_clean();
}

#[test]
fn the_resend_block_goes_ahead_in_its_own_class() {
    let mut h = PairHarness::with_configs(171, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
    });
    let sid = h.bring_up();
    h.pump_many(6);

    // Post 4 exact-fragment bulk messages (0..4) on RDMA, plus keep bulk message 4 in pending/held.
    for seq in 0..4u64 {
        assert!(h.send_from_0(Lane::Bulk, 0, seq, FULL_UNSEALED_EXTRA));
    }
    h.step_sender0();
    assert_eq!(h.sender0.outstanding(Lane::Bulk), 4);
    assert!(h.send_from_0(Lane::Bulk, 0, 4, FULL_UNSEALED_EXTRA));
    h.step_sender0();

    // Fall back and deliver Down claiming 0 bulk delivered -> 0..4 in resend_block, 4 in held.
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    h.tcp_0_to_1.clear();
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [0, 0, 0],
        },
        h.now,
    );

    // Enqueue new bulk message 5 in Q(Bulk) AND high-priority protocol messages 0, 1.
    assert!(h.send_from_0(Lane::Bulk, 0, 5, 1_000));
    assert!(h.send_from_0(Lane::Protocol, 0, 0, 64));
    assert!(h.send_from_0(Lane::Protocol, 0, 1, 64));

    // Limit each TCP turn to 20 KiB so bulk's resend block + held writes 1 message per turn.
    h.sender0.set_per_turn_cap(Some(20 * 1024));
    h.sender0.set_gather_limit(20 * 1024);

    let turn1 = h.step_sender0();
    let t1_proto: Vec<u64> = turn1
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) if message_lane(b) == Lane::Protocol => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    assert_eq!(
        t1_proto,
        vec![0, 1],
        "protocol writes ahead in its own turn"
    );
    // Bulk must remain Holding(sid) while its resend_block + held are still draining!
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(sid));

    // Inject another protocol message mid-drain and finish all bulk turns.
    assert!(h.send_from_0(Lane::Protocol, 0, 2, 64));
    let mut bulk_wire_order = Vec::new();
    for item in &turn1 {
        if let WireItem::Message(b) = item
            && message_lane(b) == Lane::Bulk
        {
            bulk_wire_order.push(msg_seq(b));
        }
    }
    let mut proto2_before_bulk5 = false;
    for _ in 0..20 {
        let items = h.step_sender0();
        for item in &items {
            if let WireItem::Message(b) = item {
                match message_lane(b) {
                    Lane::Protocol if msg_seq(b) == 2 && !bulk_wire_order.contains(&5) => {
                        proto2_before_bulk5 = true;
                    }
                    Lane::Bulk => bulk_wire_order.push(msg_seq(b)),
                    _ => {}
                }
            }
        }
        if bulk_wire_order.len() == 6 {
            break;
        }
    }
    assert!(
        proto2_before_bulk5,
        "protocol still served ahead of bulk across turns"
    );
    assert_eq!(
        bulk_wire_order,
        vec![0, 1, 2, 3, 4, 5],
        "bulk writes resend_block (0..4), then held (4), then new queue (5)"
    );
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Tcp);
    h.stop_and_assert_clean();
}

// ============================================================================
// Deterministic hand-over schedule tests
// ============================================================================

#[test]
fn a_switch_after_the_close_is_dropped() {
    // Case A: delayed wake where promote_up queued SWITCH, then close ran before sender woke.
    let mut h = PairHarness::new(180);
    let sid = h.node0.try_offer(1, h.now).unwrap();
    for _ in 0..32 {
        if h.node0
            .active_session(1)
            .is_some_and(|s| s.state.load() == HandoverState::Up)
        {
            break;
        }
        h.step_sender0();
        h.step_sender1();
        while h.deliver_one_0_to_1().is_some() {}
        while h.deliver_one_1_to_0().is_some() {}
        h.node0.poll_batch(h.now);
        h.node1.poll_batch(h.now);
    }
    // At this exact point node 0's poller promoted sid -> Up and set all 3 SWITCH bits,
    // and sender0 has NOT yet run since promotion!
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    assert_eq!(h.sender0.switches_written(Lane::Protocol), 0);

    // Close the session AND deliver Down BEFORE sender0 wakes, combining
    // SWITCH | FALL_BACK_ALL | RESEND into a single ask word!
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [0; 3],
        },
        h.now,
    );
    let pending_bits = h.shared0.ask().peek();
    assert_ne!(pending_bits & AskWord::switch_bit(Lane::Protocol), 0);
    assert_ne!(pending_bits & AskWord::FALL_BACK_ALL, 0);
    assert_ne!(pending_bits & AskWord::RESEND, 0);

    let mut batch = TcpWriteBatch::default();
    h.sender0.apply_ask_only(h.now, &mut batch);
    let items = parse_tcp_wire(&batch.bytes, DEFAULT_MAX_MESSAGE, true).unwrap();
    assert!(
        items
            .iter()
            .all(|w| !matches!(w, WireItem::Control(ControlFrame::Switch { .. }))),
        "no Switch may be written for a closed session"
    );
    for lane in Lane::ALL {
        assert_eq!(h.sender0.transport(lane), Transport::Tcp);
        assert_eq!(h.sender0.switches_written(lane), 0);
    }
    assert_eq!(h.node0.stats(h.now).counters.dropped_switches, 3);
    h.stop_and_assert_clean();

    // Case B: separate delayed wake — close happens before sender wakes with NO Down/RESEND yet,
    // and Down arrives only in a later wake.
    let mut h2 = PairHarness::new(1800);
    let sid2 = h2.node0.try_offer(1, h2.now).unwrap();
    for _ in 0..32 {
        if h2
            .node0
            .active_session(1)
            .is_some_and(|s| s.state.load() == HandoverState::Up)
        {
            break;
        }
        h2.step_sender0();
        h2.step_sender1();
        while h2.deliver_one_0_to_1().is_some() {}
        while h2.deliver_one_1_to_0().is_some() {}
        h2.node0.poll_batch(h2.now);
        h2.node1.poll_batch(h2.now);
    }
    let _ = h2.node0.close_active(1, Cause::PeerDown, h2.now);
    assert_eq!(h2.shared0.ask().peek() & AskWord::RESEND, 0);
    let first_wake = h2.step_sender0();
    assert!(
        first_wake
            .iter()
            .all(|w| !matches!(w, WireItem::Control(ControlFrame::Switch { .. }))),
        "delayed wake without Down must still drop stale Switch"
    );
    assert_eq!(h2.node0.stats(h2.now).counters.dropped_switches, 3);
    // Later wake delivers Down and finishes the closing session cleanly.
    h2.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid2,
            unknown: false,
            delivered: [0; 3],
        },
        h2.now,
    );
    let _ = h2.step_sender0();
    for lane in Lane::ALL {
        assert_eq!(h2.sender0.transport(lane), Transport::Tcp);
        assert_eq!(h2.sender0.switches_written(lane), 0);
    }
    h2.stop_and_assert_clean();
}

#[test]
fn a_down_after_the_timeout_resends_nothing() {
    // Case A: timeout wins at 100 ms; late Down at 120 ms and repeat at 140 ms resend nothing.
    let mut h = PairHarness::new(181);
    let sid = h.bring_up();
    h.pump_many(6);
    for seq in 0..4u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    h.tcp_0_to_1.clear();

    h.now += HANDOVER_BOUND;
    h.node0.tick(h.now);
    h.step_sender0();
    assert_eq!(h.sender0.resend_runs(), 0);
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);

    let late_down = ControlFrame::Down {
        session_id: sid,
        unknown: false,
        delivered: [0; 3],
    };
    h.now += Duration::from_millis(20);
    h.node0.on_control_frame(1, late_down.clone(), h.now);
    let emitted_120 = h.step_sender0();
    assert!(
        emitted_120
            .iter()
            .all(|w| !matches!(w, WireItem::Message(_)))
    );

    h.now += Duration::from_millis(20);
    h.node0.on_control_frame(1, late_down, h.now);
    let emitted_140 = h.step_sender0();
    assert!(
        emitted_140
            .iter()
            .all(|w| !matches!(w, WireItem::Message(_)))
    );

    let counters = h.node0.stats(h.now).counters;
    assert_eq!(h.sender0.resend_runs(), 0);
    assert_eq!(counters.rdma_resent, 0);
    assert_eq!(counters.late_downs, 2);
    h.stop_and_assert_clean();

    // Case B: Down arrives at 99.9 ms (wins Closed -> Resend) before tick at 100 ms.
    let mut h2 = PairHarness::new(182);
    let sid2 = h2.bring_up();
    h2.pump_many(6);
    for seq in 0..3u64 {
        assert!(h2.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h2.step_sender0();
    let _ = h2.node0.close_active(1, Cause::PeerDown, h2.now);
    h2.step_sender0();
    h2.tcp_0_to_1.clear();

    h2.now += HANDOVER_BOUND - Duration::from_micros(100);
    h2.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid2,
            unknown: false,
            delivered: [1, 0, 0],
        },
        h2.now,
    );
    // Tick right at 100 ms before sender drains: Resend already won, so timeout loses.
    h2.now += Duration::from_micros(100);
    h2.node0.tick(h2.now);
    let resent = h2.step_sender0();
    let seqs: Vec<u64> = resent
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(h2.sender0.resend_runs(), 1);
    assert_eq!(h2.node0.stats(h2.now).counters.late_downs, 0);
    assert_eq!(h2.node0.stats(h2.now).counters.rdma_lost, 0);
    h2.stop_and_assert_clean();
}

#[test]
fn a_switch_read_after_the_close_opens_no_gate() {
    let mut h = PairHarness::new(183);
    let sid = h.bring_up();
    h.pump_many(4);
    let handle = h.node1.active_session(0).unwrap();
    let _ = h.node1.close_active(0, Cause::PeerDown, h.now);
    assert!(!handle.is_gate_open(Lane::Protocol));

    h.node1.on_control_frame(
        0,
        ControlFrame::Switch {
            session_id: sid,
            lane: Lane::Protocol,
        },
        h.now,
    );
    assert!(!handle.is_gate_open(Lane::Protocol));
    assert_eq!(h.node1.stats(h.now).counters.stale_switches, 1);

    // Subsequent TCP messages on that lane do NOT acquire recv_lock at all.
    let locks_before = handle.recv_lock_acquisitions();
    for seq in 0..5u64 {
        h.wrap1.deliver(1, make_msg(Lane::Protocol, 0, 0, seq, 32));
    }
    assert_eq!(handle.recv_lock_acquisitions(), locks_before);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1, 2, 3, 4]);
    h.stop_and_assert_clean();
}

#[test]
fn a_switch_waits_for_the_old_sessions_hand_over() {
    let mut h = PairHarness::with_configs(184, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
    });
    let s1 = h.bring_up();
    h.pump_many(6);

    // Put 5 full bulk fragments in flight / pending on s1 so draining spans multiple turns.
    for seq in 0..5u64 {
        assert!(h.send_from_0(Lane::Bulk, 0, seq, FULL_UNSEALED_EXTRA));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));

    // Close s1 on node 1, flush pair drains, and deliver Down(s1, [0,0,0]) to node 0.
    let _ = h.node1.close_active(0, Cause::PeerDown, h.now);
    h.step_sender1();
    h.tcp_0_to_1.clear();
    h.tcp_1_to_0.clear();
    for _ in 0..16 {
        if h.node0.poll_batch(h.now) == 0 && h.node1.poll_batch(h.now) == 0 {
            break;
        }
    }
    h.node0.drain_pairs(h.now);
    h.node1.drain_pairs(h.now);

    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: s1,
            unknown: false,
            delivered: [0, 0, 0],
        },
        h.now,
    );

    // Cap TCP writes at 20 KiB so each turn writes exactly 1 full 32 KiB bulk message.
    h.sender0.set_per_turn_cap(Some(20 * 1024));
    h.sender0.set_gather_limit(20 * 1024);
    let _ = h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));

    // Construct a fresh session handle s2 promoted to Up and request Switch(s2, Bulk)
    // while Bulk is still Holding(s1).
    let s2_id = s1.wrapping_add(1);
    let s2_postings = {
        let closing = h.node0.closing_session(1).unwrap();
        closing.postings
    };
    let s2 = Arc::new(zero_rs_runtime::rdma::session::SessionHandle::new(
        zero_rs_runtime::rdma::session::SessionSpec {
            session_id: s2_id,
            local: 0,
            peer: 1,
            cluster_id: CLUSTER,
            v_out: 1,
            v_in: 1,
            sealed: false,
            is_offerer: true,
            nonce_a: [9u8; 16],
            nonce_b: Some([8u8; 16]),
            postings: s2_postings,
            shapes: SMALL_SHAPES,
            key_gen_out: None,
            key_gen_in: None,
            started_at: h.now,
        },
    ));
    assert!(s2.state.promote_up());
    h.shared0.set_current(Some(Arc::clone(&s2)));
    h.shared0.request_switch(Lane::Bulk, Arc::clone(&s2));

    // Next single turn must STILL hold s1 and NOT write Switch(s2, Bulk)!
    let mid = h.step_sender0();
    assert!(
        mid.iter().all(|w| !matches!(
            w,
            WireItem::Control(ControlFrame::Switch {
                session_id,
                lane: Lane::Bulk,
            }) if *session_id == s2_id
        )),
        "Switch(s2, Bulk) must wait while s1 is still Holding"
    );
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));

    // Finish draining s1's resend block: deferred Switch(s2, Bulk) fires automatically
    // strictly AFTER the last byte of s1's resend block!
    let mut saw_s2_switch = false;
    let mut bulk_seen = 0usize;
    for _ in 0..10 {
        let items = h.step_sender0();
        for item in &items {
            match item {
                WireItem::Message(b) if message_lane(b) == Lane::Bulk => {
                    assert!(!saw_s2_switch, "no s1 bulk resend after Switch(s2, Bulk)");
                    bulk_seen += 1;
                }
                WireItem::Control(ControlFrame::Switch {
                    session_id,
                    lane: Lane::Bulk,
                }) if *session_id == s2_id => {
                    saw_s2_switch = true;
                }
                _ => {}
            }
        }
        if saw_s2_switch {
            break;
        }
    }
    assert!(bulk_seen > 0);
    assert!(
        saw_s2_switch,
        "deferred Switch(s2, Bulk) fired once s1 finished"
    );
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Rdma(s2_id));
    h.stop_and_assert_clean();
}

#[test]
fn a_message_posted_in_part_is_resent_once() {
    let mut h = PairHarness::new(185);
    let sid = h.bring_up();
    h.pump_many(6);

    // Bulk has B = 32; post enough full fragments to reach exactly B - 2 outstanding
    // (accounting for any unacknowledged gate-open credit-only fragment).
    let b = u64::from(Shape::LANES[Lane::Bulk.index()].send);
    assert_eq!(b, 32);
    let init_out = h.sender0.outstanding(Lane::Bulk);
    assert!(init_out < b - 2);
    let fill = (b - 2) - init_out;
    for seq in 0..fill {
        assert!(h.send_from_0(Lane::Bulk, 0, seq, FULL_UNSEALED_EXTRA));
    }
    // Poll only node 0's local signaled SEND completions so setup probe/answer
    // send buffers return to its free list while node 1 still holds back credits.
    h.step_sender0();
    h.node0.poll_batch(h.now);
    h.step_sender0();
    assert_eq!(h.sender0.outstanding(Lane::Bulk), b - 2);

    // Now send a 100 KiB bulk message (needs 4 fragments of ~32 KiB): exactly 2
    // fragments are posted, filling outstanding to B = 32, leaving the rest partial.
    let big_seq = fill;
    let big_extra = 100 * 1024;
    let big_expected = make_msg(Lane::Bulk, 0, 0, big_seq, big_extra);
    assert!(h.send_from_0(Lane::Bulk, 0, big_seq, big_extra));
    h.step_sender0();
    h.node0.poll_batch(h.now);
    h.step_sender0();
    assert_eq!(h.sender0.outstanding(Lane::Bulk), b);
    assert!(h.sender0.has_partial(Lane::Bulk));

    // Close and transition to Holding BEFORE Down arrives: the partial message
    // MUST sit in `resend` and MUST NOT sit in `held`!
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    assert_eq!(
        h.sender0.held_len(Lane::Bulk),
        0,
        "partial message is not in held"
    );
    assert!(
        h.sender0.resend_len(Lane::Bulk) >= 1,
        "partial message is in resend"
    );

    // Fail with Down reporting d = big_seq (0..30 delivered, partial big_seq NOT delivered).
    h.tcp_0_to_1.clear();
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [0, 0, big_seq],
        },
        h.now,
    );
    let mut resent_big = Vec::new();
    for _ in 0..8 {
        let items = h.step_sender0();
        for item in items {
            if let WireItem::Message(bytes) = item
                && message_lane(&bytes) == Lane::Bulk
            {
                resent_big.push(bytes);
            }
        }
        if h.sender0.transport(Lane::Bulk) == Transport::Tcp {
            break;
        }
    }
    assert_eq!(
        resent_big.len(),
        1,
        "partial 100 KiB message resent exactly once"
    );
    assert_eq!(
        resent_big[0], big_expected,
        "resent message is whole and byte-identical"
    );
    check_msg_pattern(&resent_big[0]);
    h.stop_and_assert_clean();
}

// ============================================================================
// Panic guard, new offer teardown, boundary resend, bounded held, keys, guard
// ============================================================================

#[test]
fn a_panic_in_poller_ends_all_sessions_and_is_counted() {
    let fabric = Fabric::new(190);
    let mut cfg0 = NodeConfig::with_defaults(0, CLUSTER, 3, "sim0");
    let mut cfg1 = NodeConfig::with_defaults(1, CLUSTER, 3, "sim0");
    let mut cfg2 = NodeConfig::with_defaults(2, CLUSTER, 3, "sim0");
    cfg0.entropy = Entropy::seeded(1900);
    cfg1.entropy = Entropy::seeded(1901);
    cfg2.entropy = Entropy::seeded(1902);
    let mut node0 = Node::open(fabric.stand_in(), cfg0, RecordingInbound::new(), 4).unwrap();
    let mut node1 = Node::open(fabric.stand_in(), cfg1, RecordingInbound::new(), 4).unwrap();
    let mut node2 = Node::open(fabric.stand_in(), cfg2, RecordingInbound::new(), 4).unwrap();
    let (_sh01, mut s01) = node0.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    let (_sh02, mut s02) = node0.add_peer(2, 1, Arc::new(Wake::new())).unwrap();
    let (_sh10, s10) = node1.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let (_sh20, s20) = node2.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    let now = Instant::now();
    node0.set_tcp_out(1, true, 1, now);
    node0.set_tcp_in(1, true, 1, now);
    node0.set_tcp_out(2, true, 1, now);
    node0.set_tcp_in(2, true, 1, now);
    s01.set_tcp_connection(true, 1);
    s02.set_tcp_connection(true, 1);

    let _ = node0.try_offer(1, now).unwrap();
    let _ = node0.try_offer(2, now).unwrap();
    assert!(node0.active_session(1).is_some());
    assert!(node0.active_session(2).is_some());

    let ok = node0.run_step_guarded(now, |_| panic!("simulated poller fault"));
    assert!(!ok);
    assert!(node0.active_session(1).is_none());
    assert!(node0.active_session(2).is_none());
    let stats = node0.stats(now).counters;
    assert_eq!(stats.panics, 1);
    assert_eq!(stats.cause_count(Cause::Panic), 2);

    drop(s01);
    drop(s02);
    drop(s10);
    drop(s20);
    let _ = node0.stop(now);
    let _ = node1.stop(now);
    let _ = node2.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn a_new_offer_ends_the_old_session_first() {
    let mut h = PairHarness::new(191);
    let s1 = h.bring_up();
    h.pump_many(4);

    let s2 = s1.wrapping_add(77);
    let new_offer = OfferFrame {
        session_id: s2,
        link_layer: LinkLayer::InfiniBand,
        gid: [0; 16],
        lid: 1,
        active_mtu: 5,
        lanes: [
            LaneEndpoint {
                qp_num: 4001,
                psn: 10,
            },
            LaneEndpoint {
                qp_num: 4002,
                psn: 20,
            },
            LaneEndpoint {
                qp_num: 4003,
                psn: 30,
            },
        ],
        sealing: Sealing::Unable,
        software: false,
        nonce_a: [0x33u8; 16],
    };
    h.node1
        .on_control_frame(0, ControlFrame::Offer(new_offer), h.now);
    let items = h.step_sender1();
    assert!(items.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::Down { session_id, .. }) if *session_id == s1
    )));
    assert!(h.node1.stats(h.now).counters.new_offers >= 1);

    // Drain all of s1's flushed receives and markers first. While s1 is still
    // in Closed (not yet Done), s2 MUST remain deferred.
    for _ in 0..24 {
        if h.node1.poll_batch(h.now) == 0 {
            break;
        }
    }
    h.node1.tick(h.now);
    assert!(
        h.node1.active_session(0).is_none(),
        "deferred offer waits until closing session reaches Done"
    );

    // Complete s1's hand-over via peer Down -> sender marks Done -> tick activates s2.
    h.node1.on_control_frame(
        0,
        ControlFrame::Down {
            session_id: s1,
            unknown: false,
            delivered: [0; 3],
        },
        h.now,
    );
    h.step_sender1();
    h.node1.tick(h.now);
    let active_after = h.node1.active_session(0).map(|s| s.session_id);
    assert_eq!(active_after, Some(s2));
    h.stop_and_assert_clean();
}

#[test]
fn resend_includes_messages_numbered_at_or_above_delivered() {
    let mut h = PairHarness::new(192);
    let sid = h.bring_up();
    h.pump_many(6);

    for seq in 0..5u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.step_sender0();
    h.tcp_0_to_1.clear();

    // Receiver delivered 3 messages (0, 1, 2): resend MUST contain exactly 3 and 4.
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: sid,
            unknown: false,
            delivered: [3, 0, 0],
        },
        h.now,
    );
    let items = h.step_sender0();
    let resent: Vec<u64> = items
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    assert_eq!(resent, vec![3, 4]);
    h.stop_and_assert_clean();
}

#[test]
fn a_held_list_is_bounded_by_class_limit_and_never_grows() {
    let limits = ClassLimits {
        protocol_messages: 16,
        protocol_bytes: 64 * 1024 * 1024,
        control_messages: 16,
        control_bytes: 512 * 1024,
        control_floor_bytes: 64 * 1024,
        bulk_messages: 16,
        bulk_bytes: 512 * 1024,
        bulk_floor_bytes: 64 * 1024,
        floor_wait: Duration::from_millis(50),
    };
    let mut h = PairHarness::with_configs(193, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
        c0.class_limits = limits;
        c1.class_limits = limits;
    });

    let mut seq = 0u64;
    for _cycle in 0..6 {
        h.now += BACKOFF_MAX + Duration::from_secs(1);
        h.node0.drain_pairs(h.now);
        h.node1.drain_pairs(h.now);
        h.bring_up();
        for _ in 0..40 {
            let _ = h.send_from_0(Lane::Protocol, 0, seq, 20_000);
            seq += 1;
        }
        h.step_sender0();
        let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
        h.step_sender0();
        assert!(
            h.sender0.held_len(Lane::Protocol) <= limits.protocol_messages,
            "held list exceeded class bound: {}",
            h.sender0.held_len(Lane::Protocol)
        );
        h.pump_many(32);
        assert_eq!(h.sender0.held_len(Lane::Protocol), 0);
    }
    h.stop_and_assert_clean();
}

#[test]
fn keys_changed_end_the_session() {
    let ledger = Arc::new(Mutex::new(SealLedger::default()));
    let epoch_len = 8u64;
    let k0 = TestKeys::new(epoch_len, Arc::clone(&ledger));
    let k1 = TestKeys::new(epoch_len, Arc::clone(&ledger));
    let k0_ctrl = Arc::clone(&k0);
    let mut h = PairHarness::with_configs(194, |c0, c1| {
        c0.sealing = Sealing::Required;
        c1.sealing = Sealing::Required;
        c0.keys = Some(k0);
        c1.keys = Some(k1);
        c0.epoch_len = epoch_len;
        c1.epoch_len = epoch_len;
    });
    h.bring_up();
    h.pump_many(4);

    // Rotate node 0's outbound key generation before crossing the next 8-SEND epoch boundary.
    k0_ctrl.bump_out();
    for seq in 0..12u64 {
        assert!(h.send_from_0(Lane::Protocol, 0, seq, 28_000));
    }
    h.step_sender0();
    h.node0.tick(h.now);
    assert!(
        h.node0
            .stats(h.now)
            .counters
            .cause_count(Cause::KeysChanged)
            >= 1,
        "key generation change closes session cleanly"
    );
    assert!(matches!(
        h.sender0.transport(Lane::Protocol),
        Transport::Holding(_) | Transport::Tcp
    ));
    h.stop_and_assert_clean();
}

#[test]
fn guard_stay_sends_no_slower_than_tcp_and_go_promotes_both() {
    // Part A: In Auto mode, failing latency guard emits No { SlowerThanTcp } and stays on TCP.
    let mut h = PairHarness::with_configs(195, |c0, c1| {
        c0.auto_go_after_probe = false;
        c1.auto_go_after_probe = false;
        c0.rdma.mode = RdmaMode::Auto;
    });
    let s1 = h.node0.try_offer(1, h.now).unwrap();
    h.pump_many(12);
    assert_eq!(
        h.node0.active_session(1).unwrap().state.load(),
        HandoverState::SettingUp
    );
    let slow = GuardMeasurement {
        rdma_p50_ns: 45_000,
        tcp_p50_ns: 20_000,
        rdma_p90_ns: 90_000,
        tcp_p90_ns: 35_000,
        retried: true,
        passed: false,
    };
    h.node0.apply_guard_outcome(1, slow, h.now);
    let emitted = h.step_sender0();
    assert!(emitted.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::No {
            session_id,
            reason: NoReason::SlowerThanTcp,
        }) if *session_id == s1
    )));
    h.pump_many(16);
    assert!(h.node0.active_session(1).is_none());
    assert!(h.node1.active_session(0).is_none());
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    let reason = h.node0.stats(h.now).peers[0].last_reason.clone().unwrap();
    assert!(reason.contains("slower than TCP"));

    // Part B: Passing guard sends Ping { go: true } and promotes both ends to Up!
    h.now += BACKOFF_MAX + Duration::from_secs(1);
    h.node0.drain_pairs(h.now);
    h.node1.drain_pairs(h.now);
    let s2 = h.node0.try_offer(1, h.now).unwrap();
    h.pump_many(12);
    let fast = GuardMeasurement {
        rdma_p50_ns: 8_000,
        tcp_p50_ns: 22_000,
        rdma_p90_ns: 12_000,
        tcp_p90_ns: 40_000,
        retried: false,
        passed: true,
    };
    h.node0.apply_guard_outcome(1, fast, h.now);
    let go_items = h.step_sender0();
    assert!(go_items.iter().any(|w| matches!(
        w,
        WireItem::Control(ControlFrame::Ping {
            session_id,
            go: true,
            ..
        }) if *session_id == s2
    )));
    h.pump_many(12);
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Rdma(s2));
    assert_eq!(h.sender1.transport(Lane::Protocol), Transport::Rdma(s2));
    h.stop_and_assert_clean();

    // Part C: In On mode, even a failing latency guard still promotes to RDMA.
    let mut h_on = PairHarness::with_configs(196, |c0, c1| {
        c0.auto_go_after_probe = false;
        c1.auto_go_after_probe = false;
        c0.rdma.mode = RdmaMode::On;
        c1.rdma.mode = RdmaMode::On;
    });
    let s3 = h_on.node0.try_offer(1, h_on.now).unwrap();
    h_on.pump_many(12);
    h_on.node0.apply_guard_outcome(1, slow, h_on.now);
    h_on.pump_many(12);
    assert_eq!(h_on.sender0.transport(Lane::Protocol), Transport::Rdma(s3));
    assert_eq!(h_on.sender1.transport(Lane::Protocol), Transport::Rdma(s3));
    h_on.stop_and_assert_clean();
}

#[test]
fn tcp_wire_encoding_round_trips_messages_and_controls() {
    let mut raw = Vec::new();
    let msg = make_msg(Lane::Control, 3, 0, 42, 17);
    assert!(encode_tcp_message(&mut raw, &msg));
    let ping = ControlFrame::Ping {
        session_id: 9,
        seq: 1,
        go: false,
        payload: vec![7, 8],
    };
    ping.encode_wire(&mut raw);
    raw.extend_from_slice(&0u32.to_le_bytes());

    let parsed = parse_tcp_wire(&raw, DEFAULT_MAX_MESSAGE, true).unwrap();
    assert_eq!(
        parsed,
        vec![
            WireItem::Message(msg),
            WireItem::Control(ping),
            WireItem::KeepAlive,
        ]
    );
}

// ============================================================================
// Targeted regression tests for multi-session holding, probe binding, flushes,
// setup rollback, repeated session generations, sealing upgrades, and framing
// ============================================================================

#[test]
fn second_session_fallback_while_first_holds_bulk_drops_nothing() {
    let mut h = PairHarness::with_configs(201, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
    });
    let s1 = h.bring_up();
    h.pump_many(6);

    // Put 5 full bulk fragments in flight / pending on s1; keep Protocol idle so Protocol
    // returns immediately to Tcp when Down(s1) arrives while Bulk stays Holding(s1).
    for seq in 0..5u64 {
        assert!(h.send_from_0(Lane::Bulk, 0, seq, FULL_UNSEALED_EXTRA));
    }
    h.step_sender0();
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    let _ = h.node1.close_active(0, Cause::PeerDown, h.now);
    h.step_sender0();
    h.step_sender1();
    h.tcp_0_to_1.clear();
    h.tcp_1_to_0.clear();
    for _ in 0..24 {
        if h.node0.poll_batch(h.now) == 0 && h.node1.poll_batch(h.now) == 0 {
            break;
        }
    }
    h.node0.drain_pairs(h.now);
    h.node1.drain_pairs(h.now);

    // Prepare s1's resend block: Bulk has 4 messages to drain across turns, Protocol is empty -> Tcp.
    h.node0.on_control_frame(
        1,
        ControlFrame::Down {
            session_id: s1,
            unknown: false,
            delivered: [0, 0, 0],
        },
        h.now,
    );
    h.sender0.set_per_turn_cap(Some(20 * 1024));
    h.sender0.set_gather_limit(20 * 1024);
    let first_drain = h.step_sender0();
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);

    // Install a live new pair on slot 0 (Protocol) and switch Protocol to s2 while
    // Bulk is STILL Holding(s1).
    let s2_id = s1.wrapping_add(55);
    let p_proto = {
        let mut owner = h.node0.owner().lock().unwrap();
        let p = owner.create_pair(0).unwrap();
        let qp = owner.open_qp(0).unwrap();
        owner
            .verbs()
            .modify(qp, &zr_io::rdma::verbs::Change::Init { port: 1 })
            .unwrap();
        owner.post_receives(0).unwrap();
        p
    };
    let s1_postings = h.node0.closing_session(1).unwrap().postings;
    let s2 = Arc::new(SessionHandle::new(SessionSpec {
        session_id: s2_id,
        local: 0,
        peer: 1,
        cluster_id: CLUSTER,
        v_out: 1,
        v_in: 1,
        sealed: false,
        is_offerer: true,
        nonce_a: [4u8; 16],
        nonce_b: Some([5u8; 16]),
        postings: [p_proto, s1_postings[1], s1_postings[2]],
        shapes: SMALL_SHAPES,
        key_gen_out: None,
        key_gen_in: None,
        started_at: h.now,
    }));
    // Connect Protocol to node 1's slot 0 pair so s2 can post real SENDs.
    let n1_proto = {
        let mut owner1 = h.node1.owner().lock().unwrap();
        let p = owner1.create_pair(0).unwrap();
        let qp = owner1.open_qp(0).unwrap();
        owner1
            .verbs()
            .modify(qp, &zr_io::rdma::verbs::Change::Init { port: 1 })
            .unwrap();
        owner1
            .verbs()
            .modify(
                qp,
                &zr_io::rdma::verbs::Change::ReadyToReceive {
                    port: 1,
                    remote_qp: p_proto.qp_num,
                    remote_psn: 0,
                    mtu: 5,
                    route: zr_io::rdma::verbs::Route::Lid(1),
                    min_rnr_timer: 12,
                },
            )
            .unwrap();
        owner1
            .verbs()
            .modify(
                qp,
                &zr_io::rdma::verbs::Change::ReadyToSend {
                    psn: 0,
                    timeout: 10,
                    retry_count: 7,
                    rnr_retry: 0,
                },
            )
            .unwrap();
        owner1.post_receives(0).unwrap();
        p
    };
    {
        let owner0 = h.node0.owner().lock().unwrap();
        let qp = owner0.open_qp(0).unwrap();
        owner0
            .verbs()
            .modify(
                qp,
                &zr_io::rdma::verbs::Change::ReadyToReceive {
                    port: 1,
                    remote_qp: n1_proto.qp_num,
                    remote_psn: 0,
                    mtu: 5,
                    route: zr_io::rdma::verbs::Route::Lid(2),
                    min_rnr_timer: 12,
                },
            )
            .unwrap();
        owner0
            .verbs()
            .modify(
                qp,
                &zr_io::rdma::verbs::Change::ReadyToSend {
                    psn: 0,
                    timeout: 10,
                    retry_count: 7,
                    rnr_retry: 0,
                },
            )
            .unwrap();
    }

    assert!(s2.state.promote_up());
    h.shared0.set_current(Some(Arc::clone(&s2)));
    h.shared0.request_switch(Lane::Protocol, Arc::clone(&s2));
    let mut bulk_seen: Vec<u64> = first_drain
        .iter()
        .filter_map(|w| match w {
            WireItem::Message(b) if message_lane(b) == Lane::Bulk => Some(msg_seq(b)),
            _ => None,
        })
        .collect();
    let step_sw = h.step_sender0();
    for w in &step_sw {
        if let WireItem::Message(b) = w
            && message_lane(b) == Lane::Bulk
        {
            bulk_seen.push(msg_seq(b));
        }
    }
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Rdma(s2_id));
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));

    // Post 2 protocol messages on s2 (0, 1) and keep 1 more pending if window fills,
    // then close s2 while Bulk is STILL Holding(s1)!
    assert!(h.send_from_0(Lane::Protocol, 0, 100, 128));
    assert!(h.send_from_0(Lane::Protocol, 0, 101, 128));
    let step_post = h.step_sender0();
    for w in &step_post {
        if let WireItem::Message(b) = w
            && message_lane(b) == Lane::Bulk
        {
            bulk_seen.push(msg_seq(b));
        }
    }
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));

    let _ = s2.close(Cause::PeerDown, h.now);
    {
        let mut owner0 = h.node0.owner().lock().unwrap();
        let _ = owner0.close(0);
    }
    h.shared0.ask().set(AskWord::FALL_BACK_ALL);
    let step_fb = h.step_sender0();
    for w in &step_fb {
        if let WireItem::Message(b) = w
            && message_lane(b) == Lane::Bulk
        {
            bulk_seen.push(msg_seq(b));
        }
    }
    // Both lanes are now simultaneously in Holding for two distinct sessions without dropping or wedging!
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Holding(s1));
    assert_eq!(
        h.sender0.transport(Lane::Protocol),
        Transport::Holding(s2_id)
    );
    assert_eq!(s2.state.begin_resend([0, 0, 0]), Ok(()));
    h.shared0.ask().set(AskWord::RESEND);

    let mut proto_seen = Vec::new();
    for _ in 0..16 {
        let items = h.step_sender0();
        for w in items {
            if let WireItem::Message(b) = w {
                match message_lane(&b) {
                    Lane::Bulk => bulk_seen.push(msg_seq(&b)),
                    Lane::Protocol => proto_seen.push(msg_seq(&b)),
                    Lane::Control => {}
                }
            }
        }
        if h.sender0.transport(Lane::Bulk) == Transport::Tcp
            && h.sender0.transport(Lane::Protocol) == Transport::Tcp
        {
            break;
        }
    }
    assert_eq!(
        bulk_seen,
        vec![0, 1, 2, 3, 4],
        "s1 bulk resend preserved intact"
    );
    assert_eq!(
        proto_seen,
        vec![100, 101],
        "s2 protocol resend preserved intact"
    );
    assert_eq!(h.sender0.transport(Lane::Bulk), Transport::Tcp);
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Tcp);
    assert_eq!(
        h.node0.closing_session(1).unwrap().state.load(),
        HandoverState::Done
    );
    assert_eq!(s2.state.load(), HandoverState::Done);

    // Cleanly close manually created node 1 slot 0 pair before teardown.
    {
        let mut owner1 = h.node1.owner().lock().unwrap();
        let _ = owner1.close(0);
        let _ = owner1.hand_over(0, n1_proto.generation, h.now);
    }
    h.stop_and_assert_clean();
}

#[test]
fn premature_switch_and_unprobed_data_are_rejected() {
    let mut h = PairHarness::new(202);
    let sid = h.node0.try_offer(1, h.now).unwrap();
    h.step_sender0();
    while h.deliver_one_0_to_1().is_some() {}
    let s1 = h.node1.active_session(0).expect("acceptor created attempt");
    assert_eq!(s1.session_id, sid);

    // 1. Send a premature Switch BEFORE any Probe carrying Accept's nonce_b has passed.
    h.node1.on_control_frame(
        0,
        ControlFrame::Switch {
            session_id: sid,
            lane: Lane::Protocol,
        },
        h.now,
    );
    assert!(
        !s1.is_gate_open(Lane::Protocol),
        "premature Switch must NOT open the receive gate before probe validation"
    );
    assert!(
        !h.node1.peer_gates().is_lane_open(0, Lane::Protocol),
        "lock-free PeerGates mask must stay closed before probe validation"
    );
    let co_before = h.sender1.credit_only_posted(Lane::Protocol);
    h.step_sender1();
    assert_eq!(
        h.sender1.credit_only_posted(Lane::Protocol),
        co_before,
        "premature Switch must NOT post a gate-open credit-only fragment"
    );

    // 2. Inject an unprobed Kind::Data fragment carrying a forged credit bump (99).
    let mut writer = Writer::new(sid as u32, Lane::Protocol, false);
    let payload_msg = make_msg(Lane::Protocol, 0, 0, 77, 32);
    let mut cursor = zr_io::rdma::frame::Cursor::default();
    let mut buf = [0u8; 256];
    let written = writer
        .write_data(&[payload_msg], &mut cursor, &mut buf, 99, None)
        .unwrap();
    let qp = s1.postings[Lane::Protocol.index()].qp_num;
    assert!(h.fabric.inject_receive(
        qp,
        &buf[..written.len as usize],
        ReceiveSpec {
            byte_len: None,
            immediate: Some(written.immediate),
            status: 0,
            override_wr_id: None,
            override_qp_num: None,
        },
    ));
    h.node1.poll_batch(h.now);

    assert_eq!(h.in1.len(), 0, "unprobed data must never be delivered");
    assert!(
        h.node1.active_session(0).is_none(),
        "unprobed data must close the session"
    );
    assert!(
        h.node1
            .stats(h.now)
            .counters
            .cause_count(Cause::ProbeMissingAcceptNonce)
            >= 1
    );
    h.stop_and_assert_clean();
}

#[test]
fn unexpected_flush_on_active_pair_closes_session() {
    let mut h = PairHarness::new(203);
    h.bring_up();
    h.pump_many(6);

    // Transition node 1's active Protocol QP into error via stand-in fault so its
    // posted receives complete with IBV_WC_WR_FLUSH_ERR while session state is Up.
    let active_qp = h.node1.active_session(0).unwrap().postings[Lane::Protocol.index()].qp_num;
    h.fabric.fail_qp(active_qp);
    h.node1.poll_batch(h.now);

    assert!(
        h.node1.active_session(0).is_none(),
        "unexpected flush on an active QP must close the session"
    );
    assert!(
        h.node1
            .stats(h.now)
            .counters
            .cause_count(Cause::QueuePairError)
            >= 1
    );
    h.stop_and_assert_clean();
}

#[test]
fn setup_rollback_hands_over_pairs_so_drain_completes() {
    let mut h = PairHarness::with_configs(204, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
    });

    // Fail post_recv after posting 3 receives on lane 0 inside `create_and_init_pairs`.
    h.fabric.with_faults(|f| f.recv_fails_at = Some(4));
    assert!(h.node0.try_offer(1, h.now).is_none());
    h.fabric.with_faults(|f| f.recv_fails_at = None);

    // Because rollback called both `close` and `hand_over`, polling flushes + draining
    // reclaims every slot immediately without waiting for any sender or stalling teardown.
    for _ in 0..16 {
        if h.node0.poll_batch(h.now) == 0 {
            break;
        }
    }
    h.node0.drain_pairs(h.now);
    assert_eq!(h.fabric.posted_receive_count(), 0);

    // A subsequent offer now succeeds on the exact same reclaimed slots!
    let sid = h.bring_up();
    assert_eq!(h.sender0.transport(Lane::Protocol), Transport::Rdma(sid));
    h.stop_and_assert_clean();
}

#[test]
fn repeated_session_id_with_new_generation_uses_fresh_writer_and_seal() {
    let ledger = Arc::new(Mutex::new(SealLedger::default()));
    let k0 = TestKeys::new(64, Arc::clone(&ledger));
    let k1 = TestKeys::new(64, Arc::clone(&ledger));
    let mut h = PairHarness::with_configs(205, |c0, c1| {
        c0.shapes = SMALL_SHAPES;
        c1.shapes = SMALL_SHAPES;
        c0.sealing = Sealing::Required;
        c1.sealing = Sealing::Required;
        c0.keys = Some(k0);
        c1.keys = Some(k1);
        c0.epoch_len = 64;
        c1.epoch_len = 64;
    });

    let fixed_id = 0x7777_8888_9999_AAAAu64;
    assert_eq!(
        h.node0.try_offer_with_id(1, Some(fixed_id), h.now),
        Some(fixed_id)
    );
    h.pump_many(20);
    let gen1 = h.node0.active_session(1).unwrap().postings[0].generation;
    assert!(h.send_from_0(Lane::Protocol, 0, 0, 128));
    h.pump_many(8);
    let send_num_before = h.sender0.next_send_number(Lane::Protocol).unwrap();
    assert!(send_num_before >= 3);

    // Tear down first generation and drain.
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    h.pump_many(24);
    h.now += BACKOFF_MAX + Duration::from_secs(1);
    h.node0.drain_pairs(h.now);
    h.node1.drain_pairs(h.now);

    // Re-offer the EXACT SAME session_id under a strictly higher posting generation.
    assert_eq!(
        h.node0.try_offer_with_id(1, Some(fixed_id), h.now),
        Some(fixed_id)
    );
    h.pump_many(20);
    let gen2 = h.node0.active_session(1).unwrap().postings[0].generation;
    assert!(gen2 > gen1, "posting generation strictly increased");
    assert!(h.send_from_0(Lane::Protocol, 0, 1, 128));
    h.pump_many(8);
    assert_eq!(h.in1.lane_seqs(0, Lane::Protocol), vec![0, 1]);
    assert_eq!(ledger.lock().unwrap().duplicates, 0);
    h.stop_and_assert_clean();
}

#[test]
fn accept_upgrading_able_to_sealed_never_resurrects_closed_session() {
    let ledger = Arc::new(Mutex::new(SealLedger::default()));
    let k0 = TestKeys::new(64, Arc::clone(&ledger));
    let k1 = TestKeys::new(64, Arc::clone(&ledger));
    let mut h = PairHarness::with_configs(206, |c0, c1| {
        c0.sealing = Sealing::Able;
        c1.sealing = Sealing::Required;
        c0.keys = Some(k0);
        c1.keys = Some(k1);
    });

    let _ = h.node0.try_offer(1, h.now).unwrap();
    let offer_handle = h.node0.active_session(1).unwrap();
    assert!(offer_handle.is_sealed(), "pending Able handle fails closed");

    h.step_sender0();
    while h.deliver_one_0_to_1().is_some() {}
    let items_from_1 = h.step_sender1();
    let accept = items_from_1
        .into_iter()
        .find_map(|w| match w {
            WireItem::Control(ControlFrame::Accept(a)) => Some(a),
            _ => None,
        })
        .expect("acceptor emitted sealed Accept");
    assert!(accept.sealed);

    // Close the offer handle directly (simulating concurrent TCP gate close / sender failure)
    // BEFORE node 0 processes Accept: handle_accept must NOT allocate a fresh handle or resurrect it!
    let _ = offer_handle.close(Cause::TcpClosed, h.now);
    assert!(offer_handle.state.is_closed_or_later());

    h.node0
        .on_control_frame(1, ControlFrame::Accept(accept), h.now);
    assert!(
        Arc::ptr_eq(&h.node0.active_session(1).unwrap(), &offer_handle),
        "single SessionHandle identity preserved"
    );
    assert!(
        offer_handle.state.is_closed_or_later(),
        "closed session must never be resurrected by Accept"
    );
    assert!(
        offer_handle.nonce_b().is_none(),
        "Accept ignored after session moved to Closed"
    );

    // Verify Required key rotation between Offer and Accept closes with KeysChanged.
    let ledger2 = Arc::new(Mutex::new(SealLedger::default()));
    let rk0 = TestKeys::new(64, Arc::clone(&ledger2));
    let rk1 = TestKeys::new(64, Arc::clone(&ledger2));
    let rk0_ctrl = Arc::clone(&rk0);
    let mut h2 = PairHarness::with_configs(207, |c0, c1| {
        c0.sealing = Sealing::Required;
        c1.sealing = Sealing::Required;
        c0.keys = Some(rk0);
        c1.keys = Some(rk1);
    });
    let _ = h2.node0.try_offer(1, h2.now).unwrap();
    h2.step_sender0();
    while h2.deliver_one_0_to_1().is_some() {}
    let items2 = h2.step_sender1();
    let accept2 = items2
        .into_iter()
        .find_map(|w| match w {
            WireItem::Control(ControlFrame::Accept(a)) => Some(a),
            _ => None,
        })
        .unwrap();
    rk0_ctrl.bump_out();
    h2.node0
        .on_control_frame(1, ControlFrame::Accept(accept2), h2.now);
    assert!(h2.node0.active_session(1).is_none());
    assert!(
        h2.node0
            .stats(h2.now)
            .counters
            .cause_count(Cause::KeysChanged)
            >= 1
    );

    h.stop_and_assert_clean();
    h2.stop_and_assert_clean();
}

#[test]
fn corrupt_kind_five_oversized_ping_and_guard_pongs_cap() {
    // 1. Corrupt kind-5 CRC returns Err rather than being silently skipped.
    let mut bad = ControlFrame::Switch {
        session_id: 1,
        lane: Lane::Protocol,
    }
    .to_wire();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(parse_tcp_wire(&bad, DEFAULT_MAX_MESSAGE, true).is_err());

    // 2. Non-kind-5 node frame (kind = 9) is skipped cleanly.
    let mut other_kind = Vec::new();
    let frame_len: u32 = 8 | (1u32 << 31);
    other_kind.extend_from_slice(&frame_len.to_le_bytes());
    other_kind.extend_from_slice(&[9, 1, 0, 0, 0, 0, 0xAA, 0xBB]);
    assert_eq!(
        parse_tcp_wire(&other_kind, DEFAULT_MAX_MESSAGE, true).unwrap(),
        vec![WireItem::SkippedNodeFrame]
    );

    // 3. Ping payload above MAX_PING_PAYLOAD fails try_encode_wire cleanly.
    let big_ping = ControlFrame::Ping {
        session_id: 1,
        seq: 0,
        go: false,
        payload: vec![0u8; MAX_PING_PAYLOAD + 1],
    };
    let mut out = Vec::new();
    assert_eq!(
        big_ping.try_encode_wire(&mut out),
        Err(ControlError::PingPayloadTooLong(MAX_PING_PAYLOAD + 1))
    );
    assert!(out.is_empty());

    // 4. guard_pongs is bounded at GUARD_SAMPLES * 2 and cleared on close.
    let mut h = PairHarness::new(208);
    let sid = h.node0.try_offer(1, h.now).unwrap();
    for seq in 0..(GUARD_SAMPLES as u32 * 3) {
        h.node0.on_control_frame(
            1,
            ControlFrame::Pong {
                session_id: sid,
                seq,
                payload: Vec::new(),
            },
            h.now,
        );
    }
    assert_eq!(h.node0.guard_pongs(1).len(), GUARD_SAMPLES * 2);
    let _ = h.node0.close_active(1, Cause::PeerDown, h.now);
    assert!(h.node0.guard_pongs(1).is_empty());
    h.stop_and_assert_clean();
}

#[test]
fn own_non_data_credit_ack_does_not_cancel_switch_repeat() {
    let mut h = PairHarness::new(209);
    let sid = h.node0.try_offer(1, h.now).unwrap();

    // Advance until node 0 promotes and emits Switch; drop node 0's Protocol Switch
    // while allowing node 1's Protocol Switch through so node 0 posts a non-data CreditOnly!
    let mut dropped = false;
    for _ in 0..32 {
        let items0 = h.step_sender0();
        let _ = h.step_sender1();
        if !dropped
            && items0.iter().any(|w| {
                matches!(
                    w,
                    WireItem::Control(ControlFrame::Switch {
                        lane: Lane::Protocol,
                        ..
                    })
                )
            })
        {
            let mut kept = VecDeque::new();
            for entry in h.tcp_0_to_1.drain(..) {
                if !dropped
                    && matches!(
                        entry.item,
                        WireItem::Control(ControlFrame::Switch {
                            session_id,
                            lane: Lane::Protocol,
                        }) if session_id == sid
                    )
                {
                    dropped = true;
                    continue;
                }
                kept.push_back(entry);
            }
            h.tcp_0_to_1 = kept;
            while h.deliver_one_0_to_1().is_some() {}
            while h.deliver_one_1_to_0().is_some() {}
            h.node0.poll_batch(h.now);
            h.node1.poll_batch(h.now);
            break;
        }
        while h.deliver_one_0_to_1().is_some() {}
        while h.deliver_one_1_to_0().is_some() {}
        h.node0.poll_batch(h.now);
        h.node1.poll_batch(h.now);
    }
    assert!(dropped);
    // Let node 1 emit its own Switch(Protocol) after receiving Ping { go: true } and
    // deliver it to node 0, while node 1's gate for node 0 stays CLOSED.
    h.step_sender1();
    while h.deliver_one_1_to_0().is_some() {}
    assert!(
        h.node0
            .active_session(1)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    assert!(
        !h.node1
            .active_session(0)
            .unwrap()
            .is_gate_open(Lane::Protocol)
    );
    assert_eq!(h.sender1.transport(Lane::Protocol), Transport::Rdma(sid));

    // Node 0 sends a gate-open CreditOnly to node 1. Node 1 credits it via a normal
    // Data SEND back to node 0 — WITHOUT having opened node 1's receive gate for node 0!
    h.step_sender0();
    h.node1.poll_batch(h.now);
    assert!(h.send_from_1(Lane::Protocol, 0, 0, 64));
    h.step_sender1();
    h.node0.poll_batch(h.now);

    let written_before = h.sender0.switches_written(Lane::Protocol);
    h.now += REPEAT_INTERVAL;
    h.step_sender0();
    assert_eq!(
        h.sender0.switches_written(Lane::Protocol),
        written_before + 1,
        "acking our own non-data CreditOnly via peer Data must NOT cancel Switch repeats"
    );
    h.stop_and_assert_clean();
}

#[test]
fn link_layer_mismatch_and_missing_required_keys_are_rejected() {
    // 1. Link layer mismatch between InfiniBand and Ethernet ends with No(NotOnThisNetwork).
    let mut h = PairHarness::with_configs(210, |c0, c1| {
        c0.link_layer = LinkLayer::InfiniBand;
        c1.link_layer = LinkLayer::Ethernet;
    });
    let _ = h.node0.try_offer(1, h.now).unwrap();
    h.pump_many(10);
    assert!(h.node0.active_session(1).is_none());
    assert!(h.node1.active_session(0).is_none());
    assert!(
        h.node1
            .stats(h.now)
            .counters
            .cause_count(Cause::NotOnThisNetwork)
            >= 1
    );
    h.stop_and_assert_clean();

    // 2. Offerer with Sealing::Required and keys = None records Cause::CannotSeal once.
    let mut h2 = PairHarness::with_configs(211, |c0, _| {
        c0.sealing = Sealing::Required;
        c0.keys = None;
    });
    assert!(h2.node0.try_offer(1, h2.now).is_none());
    assert!(h2.node0.try_offer(1, h2.now).is_none());
    assert_eq!(
        h2.node0
            .stats(h2.now)
            .counters
            .cause_count(Cause::CannotSeal),
        1
    );
    h2.stop_and_assert_clean();
}

#[test]
fn protocol_queue_enforces_byte_cap_and_counts_drops() {
    let limits = ClassLimits {
        protocol_messages: 4_096,
        protocol_bytes: 4 << 20,
        ..ClassLimits::default()
    };
    let h = PairHarness::with_configs(212, |c0, c1| {
        c0.class_limits = limits;
        c1.class_limits = limits;
    });
    let mut msg = vec![0u8; 1 << 20];
    msg[0] = TAG_PROTO;
    let payload = Bytes::from(msg);
    let q = h.shared0.queues();
    let mut accepted = 0usize;
    let mut dropped = 0u64;
    for _ in 0..7 {
        if q.try_send(1, payload.clone(), h.now) {
            accepted += 1;
        } else {
            dropped += 1;
        }
    }
    assert_eq!(accepted, 4);
    assert_eq!(dropped, 3);
    assert_eq!(q.bytes(Lane::Protocol), 4 << 20);
    assert_eq!(q.dropped(Lane::Protocol), 3);
    h.stop_and_assert_clean();
}
