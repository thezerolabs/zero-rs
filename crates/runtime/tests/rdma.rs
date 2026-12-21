//! Stand-in integration tests joining the RDMA layer and three-class outbound
//! queues into [`TcpLinks`].

#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::rdma::control::{ControlFrame, class_of, message_lane, message_partition};
use zero_rs_runtime::rdma::layer::{RdmaProvider, RdmaTestConfig};
use zero_rs_runtime::rdma::select::{Cause, GUARD_SAMPLES, PeerState, RdmaMode};
use zero_rs_runtime::rdma::session::{
    AskWord, ClassLimits, DEFAULT_MAX_MESSAGE, DirectPostOutcome, Entropy, Node, NodeConfig,
    PeerSender, TcpWriteBatch, Transport, WireItem, parse_tcp_wire,
};
use zero_rs_runtime::rdma::wait::Wake;
use zero_rs_runtime::{
    GroupConfig, Inbound, LinkConfig, PeerLinks, RdmaConfig, ReplicaConfig, Runtime, TcpLinks,
    message_class_for_tag,
};
use zr_cluster::Versions;
use zr_core::RoutingSeed;
use zr_io::rdma::buffers::{Shape, cq_entries};
use zr_io::rdma::frame::Lane;
use zr_io::rdma::net::{Sysfs, gid_of_address};
use zr_io::rdma::stand_in::{DeviceSpec, Fabric, StandIn};
use zr_io::rdma::verbs::{Gid, GidKind};
use zr_testkit::ledger::Ledger;

const CLUSTER: u64 = 0x2233_4455_6677_8899;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([9; 16]);
const WAIT_LIMIT: Duration = Duration::from_secs(15);

const TAG_PROTO: u8 = 1;
const TAG_CTRL: u8 = 9;
const TAG_BULK: u8 = 10;

static SYSFS_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSysfs {
    root: PathBuf,
}

impl TempSysfs {
    fn new(hardware_devices: &[&str], virtual_devices: &[&str]) -> Self {
        let id = SYSFS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("zr-rdma-test-sysfs-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let pci_dir = root.join("devices/pci0000:00/0000:00:01.0");
        let virt_dir = root.join("devices/virtual/net/veth0");
        fs::create_dir_all(&pci_dir).expect("create pci dir");
        fs::create_dir_all(&virt_dir).expect("create virtual dir");
        for &dev in hardware_devices {
            let ib = root.join("class/infiniband").join(dev);
            fs::create_dir_all(&ib).expect("create ib device dir");
            symlink(&pci_dir, ib.join("device")).expect("symlink pci parent");
        }
        for &dev in virtual_devices {
            let ib = root.join("class/infiniband").join(dev);
            fs::create_dir_all(&ib).expect("create ib virtual device dir");
            symlink(&virt_dir, ib.join("device")).expect("symlink virtual parent");
        }
        Self { root }
    }

    fn sysfs(&self) -> Sysfs {
        Sysfs::at(&self.root)
    }
}

impl Drop for TempSysfs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// RDMA left to choose, as every test here was written for: the default
/// became Off in D591.
fn auto_rdma() -> RdmaConfig {
    RdmaConfig {
        mode: RdmaMode::Auto,
        ..RdmaConfig::default()
    }
}

fn software_roce_spec(name: &str) -> DeviceSpec {
    let mut spec = DeviceSpec::software(name);
    spec.ports[0].gids.push(Gid {
        index: 0,
        raw: gid_of_address(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        kind: GidKind::RoceV2,
        ifindex: Some(1),
    });
    spec
}

const fn tag_for(lane: Lane) -> u8 {
    match lane {
        Lane::Protocol => TAG_PROTO,
        Lane::Control => TAG_CTRL,
        Lane::Bulk => TAG_BULK,
    }
}

fn make_msg(lane: Lane, partition: u32, sender: u16, seq: u64, extra: usize) -> Bytes {
    let mut buf = Vec::with_capacity(23 + extra);
    buf.push(tag_for(lane));
    buf.extend_from_slice(&CLUSTER.to_le_bytes());
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&sender.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    for i in 0..extra {
        buf.push((seq as u8).wrapping_add((i & 0xff) as u8));
    }
    Bytes::from(buf)
}

fn msg_seq(msg: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&msg[15..23]);
    u64::from_le_bytes(raw)
}

fn msg_sender(msg: &[u8]) -> u16 {
    u16::from_le_bytes([msg[13], msg[14]])
}

#[derive(Default)]
struct Collector {
    items: Mutex<Vec<Bytes>>,
}

impl Collector {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn count(&self) -> usize {
        self.items.lock().expect("lock collector").len()
    }

    fn snapshot(&self) -> Vec<Bytes> {
        self.items.lock().expect("lock collector").clone()
    }
}

impl Inbound for Collector {
    fn deliver(&self, _version: u16, message: Bytes) {
        self.items.lock().expect("lock collector").push(message);
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT_LIMIT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(cond(), "timed out waiting for: {what}");
}

fn bind_pair() -> (TcpListener, TcpListener, Vec<SocketAddr>) {
    let l0 = TcpListener::bind("127.0.0.1:0").expect("bind 0");
    let l1 = TcpListener::bind("127.0.0.1:0").expect("bind 1");
    let addrs = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    (l0, l1, addrs)
}

fn prove_pair(a: &TcpLinks, b: &TcpLinks, got_a: &Collector, got_b: &Collector) {
    let ver = Versions::RELEASED.highest();
    assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, 0, 8)));
    assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, 0, 8)));
    wait_until("initial TCP proof messages", || {
        got_a.count() >= 1 && got_b.count() >= 1
    });
}

fn cfg_with(rdma: RdmaConfig) -> LinkConfig {
    LinkConfig {
        cluster_id: CLUSTER,
        rdma,
        ..LinkConfig::default()
    }
}

fn hw_provider(fabric: &Fabric, sysfs: &TempSysfs) -> RdmaProvider {
    RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs())
}

fn verify_stream_order(messages: &[Bytes], expected_sender: u16) {
    let mut proto = Vec::new();
    let mut ctrl = Vec::new();
    let mut bulk: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    for m in messages {
        assert_eq!(msg_sender(m), expected_sender);
        let seq = msg_seq(m);
        for (i, &byte) in m[23..].iter().enumerate() {
            assert_eq!(byte, (seq as u8).wrapping_add((i & 0xff) as u8));
        }
        match message_lane(m) {
            Lane::Protocol => proto.push(seq),
            Lane::Control => ctrl.push(seq),
            Lane::Bulk => bulk.entry(message_partition(m)).or_default().push(seq),
        }
    }
    for w in proto.windows(2) {
        assert!(w[0] < w[1], "protocol order broken: {proto:?}");
    }
    for w in ctrl.windows(2) {
        assert!(w[0] < w[1], "control order broken: {ctrl:?}");
    }
    for (part, seqs) in bulk {
        for w in seqs.windows(2) {
            assert!(w[0] < w[1], "bulk partition {part} order broken: {seqs:?}");
        }
    }
}

#[test]
fn no_device_links_stay_on_tcp_and_say_so() {
    let sysfs = TempSysfs::new(&[], &[]);
    let fabric = Fabric::with_devices(1, Vec::new());
    let (l0, l1, addrs) = bind_pair();
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    let r = a.rdma();
    assert!(
        r.unavailable.is_some(),
        "expected unavailable reason: {r:?}"
    );
    assert_eq!(r.counters.cause_count(Cause::NoDevice), 1);
    assert_eq!(r.peers[0].state, PeerState::Tcp);
    assert!(!a.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);
    assert_eq!(a.stats().rdma_peers, 0);

    a.stop();
    b.stop();
}

#[test]
fn no_library_links_stay_on_tcp_and_say_so() {
    let (l0, l1, addrs) = bind_pair();
    let missing = RdmaProvider::missing_library("libibverbs.so.1 not found");
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(missing.clone());
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(missing);
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    let r = a.rdma();
    assert!(
        r.unavailable
            .as_deref()
            .is_some_and(|s| s.contains("libibverbs")),
        "unexpected unavailable reason: {r:?}"
    );
    assert_eq!(r.counters.cause_count(Cause::LibraryMissing), 1);
    assert!(!a.rdma_thread_started());
    assert!(!a.rdma_reader_wrapped());

    a.stop();
    b.stop();
}

#[test]
fn software_device_only_under_auto_stays_on_tcp_and_says_why() {
    let sysfs = TempSysfs::new(&[], &["rxe0"]);
    let fabric = Fabric::with_devices(2, vec![software_roce_spec("rxe0")]);
    let (l0, l1, addrs) = bind_pair();
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    let r = a.rdma();
    assert!(
        r.unavailable
            .as_deref()
            .is_some_and(|s| s.contains("software device") && s.contains("rdma.software")),
        "expected software rejection message, got: {r:?}"
    );
    assert_eq!(r.counters.cause_count(Cause::SoftwareDeviceOnly), 1);
    assert!(!a.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);

    a.stop();
    b.stop();
}

#[test]
fn software_device_under_auto_with_software_set_is_used() {
    let sysfs = TempSysfs::new(&[], &["rxe0"]);
    let fabric = Fabric::with_devices(3, vec![software_roce_spec("rxe0")]);
    let (l0, l1, addrs) = bind_pair();
    let rdma = RdmaConfig {
        mode: RdmaMode::Auto,
        software: true,
        ..auto_rdma()
    };
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(rdma))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(rdma))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until("software device reaches RDMA", || {
        a.stats().rdma_peers == 1 && b.stats().rdma_peers == 1
    });
    assert!(a.rdma().peers[0].guard.is_some());

    let ver = Versions::RELEASED.highest();
    for seq in 1..=20u64 {
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, seq, 32)));
        assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, seq, 32)));
    }
    wait_until("software device traffic delivered", || {
        ga.count() == 21 && gb.count() == 21
    });
    assert!(a.stats().rdma_sent > 0);
    assert!(b.stats().rdma_received > 0);

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn on_without_a_device_refuses_to_start() {
    let sysfs = TempSysfs::new(&[], &[]);
    let fabric = Fabric::with_devices(4, Vec::new());
    let (l0, _l1, addrs) = bind_pair();
    let rdma = RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    };
    let a = TcpLinks::new(0, l0, addrs, cfg_with(rdma))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let err = a.start(Collector::new()).expect_err("must refuse startup");
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(!a.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn on_with_too_low_a_memlock_refuses_to_start() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(5);
    let (l0, _l1, addrs) = bind_pair();
    let mut test_cfg = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
    test_cfg.memlock_limit_kib = Some(Some(64));
    let rdma = RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    };
    let a = TcpLinks::new(0, l0, addrs, cfg_with(rdma))
        .unwrap()
        .with_rdma_provider(RdmaProvider::custom(test_cfg));
    let err = a
        .start(Collector::new())
        .expect_err("must refuse low memlock");
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(!a.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn on_with_a_peer_that_says_no_reports_an_error_and_uses_tcp() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(6);
    let (l0, l1, addrs) = bind_pair();
    let on_cfg = cfg_with(RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    });
    let off_cfg = cfg_with(RdmaConfig {
        mode: RdmaMode::Off,
        ..auto_rdma()
    });
    let a = TcpLinks::new(0, l0, addrs.clone(), on_cfg)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let b = TcpLinks::new(1, l1, addrs, off_cfg);
    let b = b.unwrap();
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until(
        "offerer records PeerSaidNo and unmet required count",
        || a.stats().rdma_required_unmet >= 1,
    );
    let ra = a.rdma();
    assert_eq!(ra.peers[0].state, PeerState::RequiredOnTcp);
    assert_eq!(ra.peers[0].last_cause, Some(Cause::PeerSaidNo));
    assert!(!b.rdma_thread_started());
    assert!(!b.rdma_reader_wrapped());

    let ver = Versions::RELEASED.highest();
    for seq in 1..=25u64 {
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, seq, 16)));
        assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, seq, 16)));
    }
    wait_until("TCP fallback delivers all messages", || {
        ga.count() == 26 && gb.count() == 26
    });
    verify_stream_order(&gb.snapshot(), 0);
    verify_stream_order(&ga.snapshot(), 1);

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn docs_example_links_move_to_rdma_when_a_device_is_proven() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(7);
    let (l0, l1, addrs) = bind_pair();
    let mut cfg0 = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
    cfg0.guard_tcp_bias_ns = 2_000_000;
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::custom(cfg0));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until("links promote to RDMA", || {
        a.stats().rdma_peers == 1
            && b.stats().rdma_peers == 1
            && a.stats().rdma_switches >= 3
            && b.stats().rdma_switches >= 3
    });

    let ver = Versions::RELEASED.highest();
    for seq in 1..=40u64 {
        let lane = Lane::ALL[(seq as usize) % 3];
        let part = (seq as u32) % 4;
        assert!(a.send(1, ver, make_msg(lane, part, 0, seq, 64)));
        assert!(b.send(0, ver, make_msg(lane, part, 1, seq, 64)));
    }
    wait_until("all three traffic classes delivered over RDMA", || {
        ga.count() == 41 && gb.count() == 41
    });
    verify_stream_order(&gb.snapshot(), 0);
    verify_stream_order(&ga.snapshot(), 1);

    let sa = a.stats();
    let sb = b.stats();
    assert!(sa.rdma_sent >= 30, "expected RDMA sends: {sa:?}");
    assert!(sb.rdma_received >= 30, "expected RDMA receives: {sb:?}");
    assert_eq!(
        sa.direct_send_attempts,
        sa.direct_send_hits + sa.direct_send_partial + sa.direct_send_fallbacks
    );

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn with_no_device_send_takes_todays_path_and_no_thread_starts() {
    let sysfs = TempSysfs::new(&[], &[]);
    let fabric = Fabric::with_devices(8, Vec::new());
    let (l0, l1, addrs) = bind_pair();
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    assert!(!a.rdma_thread_started());
    assert!(!b.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);
    prove_pair(&a, &b, &ga, &gb);

    let ver = Versions::RELEASED.highest();
    for seq in 1..=32u64 {
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, seq, 16)));
    }
    wait_until("TCP direct path delivers", || gb.count() == 33);
    let sa = a.stats();
    assert_eq!(sa.rdma_sent, 0);
    assert_eq!(sa.rdma_switches, 0);
    assert!(sa.direct_send_attempts >= 32);
    assert!(sa.direct_send_hits > 0);
    assert_eq!(fabric.mapped_regions(), 0);

    a.stop();
    b.stop();
}

#[test]
fn a_sender_with_nothing_it_may_take_parks_until_a_credit_or_an_ask() {
    let fabric = Fabric::new(9);
    let now = Instant::now();
    let small = [
        Shape {
            recv: 6,
            send: 2,
            inline: 64,
        },
        Shape {
            recv: 6,
            send: 2,
            inline: 64,
        },
        Shape {
            recv: 6,
            send: 2,
            inline: 64,
        },
    ];
    let mut na_cfg = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
    na_cfg.shapes = small;
    na_cfg.entropy = Entropy::seeded(90);
    let mut nb_cfg = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
    nb_cfg.shapes = small;
    nb_cfg.entropy = Entropy::seeded(91);

    let ga = Collector::new();
    let gb = Collector::new();
    let mut na = Node::open(fabric.stand_in(), na_cfg, ga, 2).unwrap();
    let mut nb = Node::open(fabric.stand_in(), nb_cfg, gb, 2).unwrap();
    let wake_a = Arc::new(Wake::new());
    let wake_b = Arc::new(Wake::new());
    let (sa, mut ta) = na.add_peer(1, 1, Arc::clone(&wake_a)).unwrap();
    let (_sb, mut tb) = nb.add_peer(0, 1, Arc::clone(&wake_b)).unwrap();

    na.set_tcp_out(1, true, 1, now);
    na.set_tcp_in(1, true, 1, now);
    nb.set_tcp_out(0, true, 1, now);
    nb.set_tcp_in(0, true, 1, now);

    // Bring both directions up via manual control relay.
    let mut ba = TcpWriteBatch::default();
    let mut bb = TcpWriteBatch::default();
    for _ in 0..12 {
        na.tick(now);
        nb.tick(now);
        ta.step(now, &mut ba);
        tb.step(now, &mut bb);
        for item in parse_tcp_wire(&ba.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                nb.on_control_frame(0, f, now);
            }
        }
        for item in parse_tcp_wire(&bb.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                na.on_control_frame(1, f, now);
            }
        }
        na.poll_batch(now);
        nb.poll_batch(now);
    }
    assert!(matches!(ta.transport(Lane::Protocol), Transport::Rdma(_)));

    // Fill the 2-credit RDMA send window with two full-fragment messages, leaving
    // a third message waiting in Q(Protocol).
    let full_extra = 32_736 - 27;
    for seq in 0..3u64 {
        assert!(
            sa.queues()
                .try_send(1, make_msg(Lane::Protocol, 0, 0, seq, full_extra), now,)
        );
    }
    ta.step(now, &mut ba);
    assert_eq!(ta.outstanding(Lane::Protocol), 2);
    assert!(
        !ta.can_take_now(now),
        "sender must report nothing it may take while credit window is full"
    );

    // Clear any leftover ring, park on wait_timeout_if, and verify the thread
    // stays parked until an ask bit rings it.
    let _ = wake_a.take();
    let parked_wake = Arc::clone(&wake_a);
    let woken = Arc::new(AtomicBool::new(false));
    let woken2 = Arc::clone(&woken);
    let waiter = thread::spawn(move || {
        let got =
            parked_wake.wait_timeout_if(Duration::from_secs(5), Duration::ZERO, false, || false);
        woken2.store(got, Ordering::Release);
    });
    wait_until("waiter parks", || wake_a.is_parked());
    thread::sleep(Duration::from_millis(15));
    assert!(
        !woken.load(Ordering::Acquire),
        "must stay parked without credit or ask"
    );

    sa.ask().set(AskWord::credit_bit(Lane::Protocol));
    waiter.join().unwrap();
    assert!(woken.load(Ordering::Acquire));

    drop(ta);
    drop(tb);
    let _ = na.stop(now);
    let _ = nb.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn the_completion_queue_holds_two_generations_of_max_peers() {
    assert_eq!(cq_entries(1), 372);
    assert_eq!(cq_entries(10), 3_720);

    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(10);
    let (l0, _l1, addrs) = bind_pair();
    let cfg = LinkConfig {
        cluster_id: CLUSTER,
        max_peers: 12,
        rdma: RdmaConfig {
            mode: RdmaMode::On,
            ..auto_rdma()
        },
        ..LinkConfig::default()
    };
    let a = TcpLinks::new(0, l0, addrs, cfg)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    a.start(Collector::new()).unwrap();
    assert_eq!(a.rdma_cq_capacity(), Some(12 * 372));
    a.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn the_timer_follows_the_smallest_election_timeout() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(11);

    // 500 ms -> bound 250 ms -> timer code 10; 600 ms -> code 11; 250 ms -> code 8.
    for (election_ms, want_code) in [(500u64, 10u8), (600, 11), (250, 8)] {
        let (l0, _l1, addrs) = bind_pair();
        let a = TcpLinks::new(
            0,
            l0,
            addrs,
            cfg_with(RdmaConfig {
                mode: RdmaMode::On,
                ..auto_rdma()
            }),
        )
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
        a.bound_failure_detection(Duration::from_millis(election_ms / 2));
        a.start(Collector::new()).unwrap();
        assert_eq!(a.rdma_timeout_code(), Some(want_code));
        a.stop();
    }

    // Below ~242 ms (e.g. 200 ms -> bound 100 ms), auto stays on TCP and names why.
    let (l0, _l1, addrs) = bind_pair();
    let short = TcpLinks::new(0, l0, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    short.bound_failure_detection(Duration::from_millis(100));
    short.start(Collector::new()).unwrap();
    assert!(!short.rdma_thread_started());
    assert_eq!(
        short
            .rdma()
            .counters
            .cause_count(Cause::ElectionTimeoutTooShort),
        1
    );
    short.stop();

    // Runtime::builder().group(...) propagates half of the smallest election
    // timeout across all partitions via PeerLinks::bound_failure_detection.
    fn tune_partition(rc: &mut ReplicaConfig) {
        rc.election_timeout = if rc.partition == 1 {
            250_000_000
        } else {
            600_000_000
        };
    }
    let l0 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let peers = vec![
        l0.local_addr().unwrap(),
        l1.local_addr().unwrap(),
        l2.local_addr().unwrap(),
    ];
    let links = Arc::new(
        TcpLinks::new(
            0,
            l0,
            peers,
            cfg_with(RdmaConfig {
                mode: RdmaMode::On,
                ..auto_rdma()
            }),
        )
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs)),
    );
    let mut g = GroupConfig::new(CLUSTER, 0, 3, GROUP_SEED);
    g.new_group = true;
    g.tune = tune_partition;
    let peer_links = Arc::clone(&links);
    let rt = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .group(g, peer_links)
        .start()
        .unwrap();
    assert_eq!(links.rdma_timeout_code(), Some(8));
    rt.shutdown();
    drop(l1);
    drop(l2);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn a_device_without_a_pci_parent_is_software() {
    // Hardware vendor ID, but its sysfs `device` link points to `devices/virtual/...`.
    let sysfs = TempSysfs::new(&[], &["mlx_virt0"]);
    let spec = DeviceSpec::hardware("mlx_virt0");
    let fabric = Fabric::with_devices(12, vec![spec]);
    let (l0, _l1, addrs) = bind_pair();

    let a = TcpLinks::new(0, l0, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    a.start(Collector::new()).unwrap();
    assert!(!a.rdma_thread_started());
    assert_eq!(a.rdma().counters.cause_count(Cause::SoftwareDeviceOnly), 1);
    a.stop();

    // With rdma.software = true, the same device is accepted.
    let (l0, _l1, addrs) = bind_pair();
    let b = TcpLinks::new(
        0,
        l0,
        addrs,
        cfg_with(RdmaConfig {
            mode: RdmaMode::Auto,
            software: true,
            ..auto_rdma()
        }),
    )
    .unwrap()
    .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    b.start(Collector::new()).unwrap();
    assert!(b.rdma_thread_started());
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn auto_stays_on_tcp_with_a_peer_where_rdma_is_slower() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(13);
    let (l0, l1, addrs) = bind_pair();
    let mut slow_cfg = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
    slow_cfg.guard_rdma_bias_ns = 50_000_000;
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::custom(slow_cfg));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until("guard rejects slower RDMA after one retry", || {
        a.rdma().counters.cause_count(Cause::SlowerThanTcp) >= 1
    });
    let ra = a.rdma();
    let p = &ra.peers[0];
    assert!(
        matches!(p.state, PeerState::Tcp | PeerState::BackingOff),
        "unexpected state: {:?}",
        p.state
    );
    let m = p.guard.expect("guard measurement recorded");
    assert!(m.retried, "guard must measure once more before rejecting");
    assert!(!m.passed);
    assert!(
        p.last_reason
            .as_deref()
            .is_some_and(|r| r.contains("slower than TCP with peer 1:")),
        "unexpected reason: {:?}",
        p.last_reason
    );
    assert_eq!(a.stats().rdma_switches, 0);
    assert_eq!(b.stats().rdma_switches, 0);

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn the_guard_decides_once_and_the_offerer_sends_it() {
    // Case 1: fast RDMA -> offerer sends exactly one "go", acceptor sends zero.
    {
        let sysfs = TempSysfs::new(&["sim0"], &[]);
        let fabric = Fabric::new(14);
        let (l0, l1, addrs) = bind_pair();
        let mut fast = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
        fast.guard_tcp_bias_ns = 2_000_000;
        let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
            .unwrap()
            .with_rdma_provider(RdmaProvider::custom(fast));
        let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
            .unwrap()
            .with_rdma_provider(hw_provider(&fabric, &sysfs));
        let ga = Collector::new();
        let gb = Collector::new();
        a.start(ga.clone()).unwrap();
        b.start(gb.clone()).unwrap();
        prove_pair(&a, &b, &ga, &gb);
        wait_until("fast guard promotes", || {
            a.stats().rdma_peers == 1 && b.stats().rdma_peers == 1
        });
        assert_eq!(a.rdma_guard_outcomes(), (1, 0));
        assert_eq!(b.rdma_guard_outcomes(), (0, 0));
        a.stop();
        b.stop();
    }

    // Case 2: slow RDMA -> offerer sends exactly one "stay", acceptor sends zero.
    {
        let sysfs = TempSysfs::new(&["sim0"], &[]);
        let fabric = Fabric::new(15);
        let (l0, l1, addrs) = bind_pair();
        let mut slow = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
        slow.guard_rdma_bias_ns = 50_000_000;
        let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
            .unwrap()
            .with_rdma_provider(RdmaProvider::custom(slow));
        let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
            .unwrap()
            .with_rdma_provider(hw_provider(&fabric, &sysfs));
        let ga = Collector::new();
        let gb = Collector::new();
        a.start(ga.clone()).unwrap();
        b.start(gb.clone()).unwrap();
        prove_pair(&a, &b, &ga, &gb);
        wait_until("slow guard stays on TCP", || {
            a.rdma_guard_outcomes().1 == 1
                && b.rdma().counters.cause_count(Cause::SlowerThanTcp) >= 1
        });
        assert_eq!(a.rdma_guard_outcomes(), (0, 1));
        assert_eq!(b.rdma_guard_outcomes(), (0, 0));
        a.stop();
        b.stop();
    }
}

#[test]
fn with_no_library_the_reader_is_unwrapped() {
    // 1. Missing library under auto -> unwrapped, no thread.
    let (l0, _l1, addrs) = bind_pair();
    let missing = TcpLinks::new(0, l0, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::missing_library("no library"));
    missing.start(Collector::new()).unwrap();
    assert!(!missing.rdma_reader_wrapped());
    assert!(!missing.rdma_thread_started());
    missing.stop();

    // 2. Mode off -> unwrapped, no thread, even when a device exists.
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(16);
    let (l0, _l1, addrs) = bind_pair();
    let off = TcpLinks::new(
        0,
        l0,
        addrs,
        cfg_with(RdmaConfig {
            mode: RdmaMode::Off,
            ..auto_rdma()
        }),
    )
    .unwrap()
    .with_rdma_provider(hw_provider(&fabric, &sysfs));
    off.start(Collector::new()).unwrap();
    assert!(!off.rdma_reader_wrapped());
    assert!(!off.rdma_thread_started());
    assert_eq!(fabric.mapped_regions(), 0);
    off.stop();

    // 3. Library loaded with zero devices under auto -> wrapped, no thread.
    let empty_fabric = Fabric::with_devices(17, Vec::new());
    let (l0, _l1, addrs) = bind_pair();
    let loaded_empty = TcpLinks::new(0, l0, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(
            empty_fabric.stand_in(),
            sysfs.sysfs(),
        ));
    loaded_empty.start(Collector::new()).unwrap();
    assert!(loaded_empty.rdma_reader_wrapped());
    assert!(!loaded_empty.rdma_thread_started());
    assert_eq!(empty_fabric.mapped_regions(), 0);
    loaded_empty.stop();
}

type ConnectedNodes = (
    Fabric,
    Node<StandIn>,
    Node<StandIn>,
    PeerSender<StandIn>,
    PeerSender<StandIn>,
    Arc<Collector>,
    Arc<Collector>,
    Instant,
);

fn setup_connected_nodes(seed: u64, shapes: [Shape; 3]) -> ConnectedNodes {
    let fabric = Fabric::new(seed);
    let now = Instant::now();
    let mut cfg_a = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
    cfg_a.shapes = shapes;
    cfg_a.class_limits = ClassLimits::default();
    cfg_a.entropy = Entropy::seeded(seed * 10 + 1);
    let mut cfg_b = NodeConfig::with_defaults(1, CLUSTER, 2, "sim0");
    cfg_b.shapes = shapes;
    cfg_b.class_limits = ClassLimits::default();
    cfg_b.entropy = Entropy::seeded(seed * 10 + 2);

    let ga = Collector::new();
    let gb = Collector::new();
    let mut na = Node::open(fabric.stand_in(), cfg_a, ga.clone(), 2).unwrap();
    let mut nb = Node::open(fabric.stand_in(), cfg_b, gb.clone(), 2).unwrap();
    let (_, mut ta) = na.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    let (_, mut tb) = nb.add_peer(0, 1, Arc::new(Wake::new())).unwrap();
    na.set_tcp_out(1, true, 1, now);
    na.set_tcp_in(1, true, 1, now);
    nb.set_tcp_out(0, true, 1, now);
    nb.set_tcp_in(0, true, 1, now);

    let mut ba = TcpWriteBatch::default();
    let mut bb = TcpWriteBatch::default();
    for _ in 0..16 {
        na.tick(now);
        nb.tick(now);
        ta.step(now, &mut ba);
        tb.step(now, &mut bb);
        for item in parse_tcp_wire(&ba.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                nb.on_control_frame(0, f, now);
            }
        }
        for item in parse_tcp_wire(&bb.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                na.on_control_frame(1, f, now);
            }
        }
        na.poll_batch(now);
        nb.poll_batch(now);
    }
    for lane in Lane::ALL {
        assert!(matches!(ta.transport(lane), Transport::Rdma(_)));
        assert!(matches!(tb.transport(lane), Transport::Rdma(_)));
    }
    (fabric, na, nb, ta, tb, ga, gb, now)
}

#[test]
fn direct_send_waits_for_the_queue() {
    let shapes = [
        Shape {
            recv: 12,
            send: 8,
            inline: 128,
        },
        Shape {
            recv: 12,
            send: 8,
            inline: 128,
        },
        Shape {
            recv: 12,
            send: 8,
            inline: 128,
        },
    ];
    let (fabric, mut na, mut nb, mut ta, tb, _ga, gb, now) = setup_connected_nodes(18, shapes);
    let poster = ta.lane_poster(Lane::Protocol);

    // 1. Direct post succeeds when Q(Protocol) is empty and sender holds nothing.
    let m0 = make_msg(Lane::Protocol, 0, 0, 0, 16);
    assert_eq!(
        poster.try_post(&[(1, m0)], now),
        DirectPostOutcome::Accepted
    );

    // 2. While a message sits queued in Q(Protocol), direct post must refuse and queue.
    let m1 = make_msg(Lane::Protocol, 0, 0, 1, 16);
    assert!(ta.shared().queues().try_send(1, m1, now));
    let m2 = make_msg(Lane::Protocol, 0, 0, 2, 16);
    assert_eq!(
        poster.try_post(&[(1, m2.clone())], now),
        DirectPostOutcome::Queued
    );
    assert!(ta.shared().queues().try_send(1, m2, now));

    // Flush queued [m1, m2] through T.
    let mut batch = TcpWriteBatch::default();
    ta.step(now, &mut batch);

    // 3. Schedule H7/H8: while T flags sender_holding, direct post refuses and queues.
    ta.set_sender_holding(Lane::Protocol, true);
    let m3 = make_msg(Lane::Protocol, 0, 0, 3, 16);
    assert_eq!(
        poster.try_post(&[(1, m3.clone())], now),
        DirectPostOutcome::Queued
    );
    ta.set_sender_holding(Lane::Protocol, false);
    assert_eq!(
        poster.try_post(&[(1, m3)], now),
        DirectPostOutcome::Accepted
    );

    // 4. Direct post on a closed/fallback transition returns Fallback without deadlock.
    let poster_arc = Arc::new(poster);
    let p_bg = Arc::clone(&poster_arc);
    let stop_bg = Arc::new(AtomicBool::new(false));
    let stop_bg2 = Arc::clone(&stop_bg);
    let writer = thread::spawn(move || {
        let mut seq = 100u64;
        while !stop_bg2.load(Ordering::Relaxed) {
            let msg = make_msg(Lane::Protocol, 0, 0, seq, 8);
            let _ = p_bg.try_post(&[(1, msg)], Instant::now());
            seq += 1;
            if seq > 103 {
                break;
            }
        }
    });
    nb.poll_batch(now);
    let _ = na.close_active(1, Cause::PeerDown, now);
    ta.step_tcp_and_transitions(now, &mut batch);
    stop_bg.store(true, Ordering::Relaxed);
    writer.join().unwrap();

    nb.poll_batch(now);
    let got = gb.snapshot();
    let seqs: Vec<u64> = got.iter().map(|m| msg_seq(m)).collect();
    assert!(
        seqs.starts_with(&[0, 1, 2, 3]),
        "direct post overtook queued or held message: {seqs:?}"
    );
    for w in seqs.windows(2) {
        assert!(w[0] < w[1], "order violated across direct post: {seqs:?}");
    }

    poster_arc.disarm();
    drop(ta);
    drop(tb);
    let _ = na.stop(now);
    let _ = nb.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn a_direct_post_waits_for_a_message_posted_in_part() {
    let shapes = [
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
    let (fabric, mut na, mut nb, mut ta, mut tb, _ga, gb, now) = setup_connected_nodes(19, shapes);
    let poster = ta.lane_poster(Lane::Bulk);
    let full_extra = 32_736 - 27;

    // Bring bulk lane to B - 2 (= 2) outstanding fragments.
    for seq in 0..2u64 {
        assert!(
            ta.shared()
                .queues()
                .try_send(1, make_msg(Lane::Bulk, 0, 0, seq, full_extra), now,)
        );
    }
    // Follow with a 100 KiB message (~4 fragments) so exactly 2 fragments post,
    // leaving `has_partial(Lane::Bulk) == true`.
    let big = make_msg(Lane::Bulk, 0, 0, 2, 100 * 1024);
    assert!(ta.shared().queues().try_send(1, big, now));

    let mut ba = TcpWriteBatch::default();
    let mut bb = TcpWriteBatch::default();
    ta.step(now, &mut ba);
    assert!(
        ta.has_partial(Lane::Bulk),
        "100 KiB message must be partial"
    );
    assert_eq!(ta.outstanding(Lane::Bulk), 4);

    // Direct post MUST queue while a message is posted in part (even if credits free up
    // before T posts the tail fragments).
    nb.poll_batch(now);
    tb.step(now, &mut bb);
    na.poll_batch(now);

    let after = make_msg(Lane::Bulk, 0, 0, 3, 32);
    assert_eq!(
        poster.try_post(&[(1, after.clone())], now),
        DirectPostOutcome::Queued
    );
    assert!(ta.shared().queues().try_send(1, after, now));

    // Finish draining remaining fragments and the queued follow-up message.
    for _ in 0..8 {
        ta.step(now, &mut ba);
        nb.poll_batch(now);
        tb.step(now, &mut bb);
        na.poll_batch(now);
    }
    let got = gb.snapshot();
    assert_eq!(got.len(), 4, "expected all 4 bulk messages delivered once");
    let seqs: Vec<u64> = got.iter().map(|m| msg_seq(m)).collect();
    assert_eq!(seqs, vec![0, 1, 2, 3]);
    verify_stream_order(&got, 0);

    poster.disarm();
    drop(ta);
    drop(tb);
    let _ = na.stop(now);
    let _ = nb.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn every_tag_has_one_class_on_both_transports() {
    let mut seen = HashSet::new();
    for tag in 0..=u8::MAX {
        let tcp_class = message_class_for_tag(tag);
        let rdma_class = class_of(tag).index() as u8;
        assert_eq!(tcp_class, rdma_class, "tag {tag} class mismatch");
        seen.insert(tcp_class);
    }
    assert_eq!(seen.len(), 3);
}

#[test]
fn tcp_links_work_unchanged_under_auto_with_no_device() {
    let sysfs = TempSysfs::new(&[], &[]);
    let fabric = Fabric::with_devices(20, Vec::new());
    let (l0, l1, addrs) = bind_pair();
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto_rdma()))
        .unwrap()
        .with_rdma_provider(RdmaProvider::from_verbs(fabric.stand_in(), sysfs.sysfs()));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    let ver = Versions::RELEASED.highest();
    let batch: Vec<(u16, Bytes)> = (0..18u64)
        .map(|seq| {
            let lane = Lane::ALL[(seq as usize) % 3];
            (ver, make_msg(lane, (seq as u32) % 3, 0, seq, 48))
        })
        .collect();
    assert_eq!(a.send_batch(1, &batch), batch.len());
    for seq in 0..12u64 {
        assert!(b.send(0, ver, make_msg(Lane::Control, 0, 1, seq, 24)));
    }
    wait_until("all TCP batch and single messages delivered", || {
        gb.count() == 18 && ga.count() == 12
    });
    verify_stream_order(&gb.snapshot(), 0);
    verify_stream_order(&ga.snapshot(), 1);
    let sa = a.stats();
    assert_eq!(sa.rdma_peers, 0);
    assert_eq!(sa.rdma_sent, 0);
    assert_eq!(sa.rdma_received, 0);

    a.stop();
    b.stop();
}

#[test]
fn stop_joins_senders_before_stopping_rdma_owner() {
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(21);
    let (l0, l1, addrs) = bind_pair();
    let on = RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    };
    let a = Arc::new(
        TcpLinks::new(0, l0, addrs.clone(), cfg_with(on))
            .unwrap()
            .with_rdma_provider(hw_provider(&fabric, &sysfs)),
    );
    let b = Arc::new(
        TcpLinks::new(1, l1, addrs, cfg_with(on))
            .unwrap()
            .with_rdma_provider(hw_provider(&fabric, &sysfs)),
    );
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until("both sides on RDMA before stop", || {
        a.stats().rdma_peers == 1 && b.stats().rdma_peers == 1
    });

    let ver = Versions::RELEASED.highest();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let a_bg = Arc::clone(&a);
    let sf = Arc::clone(&stop_flag);
    let producer = thread::spawn(move || {
        let mut seq = 1u64;
        while !sf.load(Ordering::Relaxed) {
            let _ = a_bg.send(1, ver, make_msg(Lane::Protocol, 0, 0, seq, 32));
            seq += 1;
            if seq.is_multiple_of(32) {
                thread::yield_now();
            }
        }
    });
    wait_until("RDMA direct/sender traffic flowing", || {
        a.stats().rdma_sent >= 16
    });
    stop_flag.store(true, Ordering::Relaxed);
    producer.join().unwrap();

    // Stop joins all peer senders T and disarms all DirectLane posters before
    // joining zr-rdma, allowing Owner::stop to reclaim exclusive ownership and
    // release every registered memory region and posted receive buffer.
    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
    assert_eq!(fabric.posted_receive_count(), 0);
    assert_eq!(a.stats().rdma_peers, 0);
    assert_eq!(b.stats().rdma_peers, 0);
}

#[test]
fn control_queue_cap_and_ping_pong_guards_reject_floods_and_duplicates() {
    let shapes = [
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
    let fabric = Fabric::new(22);
    let now = Instant::now();
    let mut cfg_a = NodeConfig::with_defaults(0, CLUSTER, 2, "sim0");
    cfg_a.shapes = shapes;
    cfg_a.entropy = Entropy::seeded(220);
    let mut na = Node::open(fabric.stand_in(), cfg_a, Collector::new(), 2).unwrap();
    let (sa, ta) = na.add_peer(1, 1, Arc::new(Wake::new())).unwrap();
    na.set_tcp_out(1, true, 1, now);
    na.set_tcp_in(1, true, 1, now);

    // 1. Outbound control queue stays capped at 64, drops excess best-effort
    //    Ping/Pong frames, and preserves critical Down/Switch frames.
    for seq in 0..100u32 {
        sa.queue_control(ControlFrame::Ping {
            session_id: 7,
            seq,
            go: false,
            payload: Vec::new(),
        });
    }
    let down = ControlFrame::Down {
        session_id: 7,
        unknown: false,
        delivered: [3, 2, 1],
    };
    sa.queue_control(down.clone());
    sa.queue_control(down.clone());
    let mut drained = Vec::new();
    sa.drain_control(&mut drained);
    assert_eq!(drained.len(), 64);
    assert_eq!(drained.iter().filter(|f| **f == down).count(), 1);

    // 2. During SettingUp: offerer ignores Ping { go: true } without echoing Pong,
    //    and guard_pongs deduplicates and rejects seq >= GUARD_SAMPLES * 2.
    let sid = na.try_offer(1, now).unwrap();
    drained.clear();
    sa.drain_control(&mut drained);
    na.on_control_frame(
        1,
        ControlFrame::Ping {
            session_id: sid,
            seq: 5,
            go: true,
            payload: Vec::new(),
        },
        now,
    );
    drained.clear();
    sa.drain_control(&mut drained);
    assert!(drained.is_empty(), "offerer must not echo Ping(go=true)");

    for _ in 0..5 {
        na.on_control_frame(
            1,
            ControlFrame::Pong {
                session_id: sid,
                seq: 12,
                payload: Vec::new(),
            },
            now,
        );
    }
    na.on_control_frame(
        1,
        ControlFrame::Pong {
            session_id: sid,
            seq: (GUARD_SAMPLES * 2) as u32,
            payload: Vec::new(),
        },
        now,
    );
    assert_eq!(na.guard_pongs(1), &[12]);

    drop(ta);
    let _ = na.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);

    // 3. Once Up, Ping is ignored (no Pong echoed) and Pong is ignored.
    let (fabric2, mut na2, mut nb2, ta2, tb2, _ga, _gb, now2) = setup_connected_nodes(23, shapes);
    let sid2 = na2.active_session(1).unwrap().session_id;
    let mut drain_up = Vec::new();
    ta2.shared().drain_control(&mut drain_up);
    tb2.shared().drain_control(&mut drain_up);
    na2.on_control_frame(
        1,
        ControlFrame::Ping {
            session_id: sid2,
            seq: 1,
            go: false,
            payload: vec![0u8; 8],
        },
        now2,
    );
    nb2.on_control_frame(
        0,
        ControlFrame::Ping {
            session_id: sid2,
            seq: 1,
            go: false,
            payload: vec![0u8; 8],
        },
        now2,
    );
    na2.on_control_frame(
        1,
        ControlFrame::Pong {
            session_id: sid2,
            seq: 1,
            payload: Vec::new(),
        },
        now2,
    );
    drain_up.clear();
    ta2.shared().drain_control(&mut drain_up);
    assert!(drain_up.is_empty(), "must not echo Ping after SettingUp");
    drain_up.clear();
    tb2.shared().drain_control(&mut drain_up);
    assert!(drain_up.is_empty(), "must not echo Ping after SettingUp");
    assert!(
        na2.guard_pongs(1).is_empty(),
        "must ignore Pong after SettingUp"
    );

    drop(ta2);
    drop(tb2);
    let _ = na2.stop(now2);
    let _ = nb2.stop(now2);
    assert_eq!(fabric2.mapped_regions(), 0);
}

#[test]
fn closing_handover_done_clears_transitioning_and_idle_poller_wakes_twenty_times_per_second() {
    let shapes = [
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

    // 1. Stand-in Node pair: once a closed session completes hand-over (`Done`),
    //    `has_setting_up_or_closing()` must return `false` on both offerer and acceptor.
    let (fabric, mut na, mut nb, mut ta, mut tb, _ga, _gb, mut now) =
        setup_connected_nodes(61, shapes);
    assert!(!na.has_setting_up_or_closing());
    assert!(!nb.has_setting_up_or_closing());

    assert!(na.fail_lane_qp(1, Lane::Protocol));
    let _ = na.poll_batch(now);
    assert!(na.has_setting_up_or_closing());

    let mut ba = TcpWriteBatch::default();
    let mut bb = TcpWriteBatch::default();
    for _ in 0..8 {
        now += Duration::from_millis(5);
        na.tick(now);
        nb.tick(now);
        ta.step(now, &mut ba);
        tb.step(now, &mut bb);
        for item in parse_tcp_wire(&ba.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                nb.on_control_frame(0, f, now);
            }
        }
        for item in parse_tcp_wire(&bb.bytes, DEFAULT_MAX_MESSAGE, true).unwrap() {
            if let WireItem::Control(f) = item {
                na.on_control_frame(1, f, now);
            }
        }
    }
    assert!(
        !na.has_setting_up_or_closing(),
        "offerer closing slot at Done must not keep node transitioning"
    );
    assert!(
        !nb.has_setting_up_or_closing(),
        "acceptor closing slot at Done must not keep node transitioning"
    );
    drop(ta);
    drop(tb);
    let _ = na.stop(now);
    let _ = nb.stop(now);
    assert_eq!(fabric.mapped_regions(), 0);

    // 2. Poller wake-up count over 1 second after session closes with no live session:
    //    expect ~20 wakes (50 ms IDLE_POLL_WAIT), not thousands (200 us spin).
    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric_live = Fabric::new(62);
    let (l0, l1, addrs) = bind_pair();
    let auto = auto_rdma();
    let mut tcfg_a = RdmaTestConfig::new(fabric_live.stand_in(), sysfs.sysfs());
    tcfg_a.guard_rdma_bias_ns = 50_000_000;
    let tcfg_b = RdmaTestConfig::new(fabric_live.stand_in(), sysfs.sysfs());
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(auto))
        .unwrap()
        .with_rdma_provider(RdmaProvider::custom(tcfg_a));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(auto))
        .unwrap()
        .with_rdma_provider(RdmaProvider::custom(tcfg_b));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();
    prove_pair(&a, &b, &ga, &gb);

    // Wait for 3 guard rejections so backoff reaches 4 s, giving a quiet >= 1 s window
    // with closed sessions on both nodes and no live RDMA session.
    wait_until("guard rejects three offers into 4 s backoff", || {
        a.rdma().counters.cause_count(Cause::SlowerThanTcp) >= 3
            && a.stats().rdma_peers == 0
            && b.stats().rdma_peers == 0
    });
    thread::sleep(Duration::from_millis(80));

    let wa0 = a.rdma_poller_wakes();
    let wb0 = b.rdma_poller_wakes();
    thread::sleep(Duration::from_secs(1));
    let da = a.rdma_poller_wakes().saturating_sub(wa0);
    let db = b.rdma_poller_wakes().saturating_sub(wb0);

    a.stop();
    b.stop();

    assert!(
        (8..=60).contains(&da),
        "expected ~20 idle poller wake-ups/s on offerer after close, got {da}"
    );
    assert!(
        (8..=60).contains(&db),
        "expected ~20 idle poller wake-ups/s on acceptor after close, got {db}"
    );
}

#[test]
fn completion_channel_wakes_quiet_event_poller_in_submillisecond_latency() {
    use std::sync::Condvar;

    #[derive(Default)]
    struct TimedInbound {
        state: Mutex<(usize, Option<Instant>)>,
        cv: Condvar,
    }

    impl Inbound for TimedInbound {
        fn deliver(&self, _version: u16, _message: Bytes) {
            let now = Instant::now();
            let mut g = self.state.lock().expect("lock timed inbound");
            g.0 += 1;
            g.1 = Some(now);
            self.cv.notify_all();
        }
    }

    impl TimedInbound {
        fn count(&self) -> usize {
            self.state.lock().expect("lock").0
        }

        fn wait_for_count(&self, target: usize) -> Instant {
            let mut g = self.state.lock().expect("lock");
            let deadline = Instant::now() + WAIT_LIMIT;
            while g.0 < target {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "timed out waiting for inbound count {target}"
                );
                let (ng, _) = self.cv.wait_timeout(g, rem).expect("wait");
                g = ng;
            }
            g.1.expect("delivery timestamp")
        }
    }

    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(63);
    let (l0, l1, addrs) = bind_pair();
    let on = RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    };
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(on))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(on))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let ga = Arc::new(TimedInbound::default());
    let gb = Arc::new(TimedInbound::default());
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    let ver = Versions::RELEASED.highest();
    assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, 0, 8)));
    assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, 0, 8)));
    let _ = ga.wait_for_count(1);
    let _ = gb.wait_for_count(1);
    wait_until("both sides on RDMA", || {
        a.stats().rdma_peers == 1
            && b.stats().rdma_peers == 1
            && a.stats().rdma_switches >= 3
            && b.stats().rdma_switches >= 3
    });

    // Warm up one RDMA send on Protocol lane.
    let base = gb.count();
    assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, 1, 32)));
    let _ = gb.wait_for_count(base + 1);
    wait_until("Protocol send counted on RDMA", || a.stats().rdma_sent >= 1);

    // Measure 9 messages each sent after >= 80 ms of complete quiet (receiving poller
    // parked in ACTIVE_POLL_SLOW = 5 ms event wait).
    let mut samples = Vec::with_capacity(9);
    for seq in 2..=10u64 {
        thread::sleep(Duration::from_millis(80));
        let want = gb.count() + 1;
        let sent_at = Instant::now();
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, seq, 32)));
        let arrived_at = gb.wait_for_count(want);
        samples.push(arrived_at.saturating_duration_since(sent_at));
    }
    samples.sort_unstable();

    a.stop();
    b.stop();

    let min = samples[0];
    let median = samples[samples.len() / 2];
    assert!(
        min < Duration::from_millis(1) && median < Duration::from_millis(3),
        "completion channel must wake quiet receiving poller promptly (samples={samples:?}, min={min:?}, median={median:?})"
    );
}

#[test]
fn poller_panic_hands_all_three_rdma_lanes_back_to_tcp_and_rdma_stats_returns_promptly() {
    use zero_rs_runtime::rdma::select::HANDOVER_BOUND;

    let sysfs = TempSysfs::new(&["sim0"], &[]);
    let fabric = Fabric::new(64);
    let (l0, l1, addrs) = bind_pair();
    let on = RdmaConfig {
        mode: RdmaMode::On,
        ..auto_rdma()
    };
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg_with(on))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let b = TcpLinks::new(1, l1, addrs, cfg_with(on))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs));
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    prove_pair(&a, &b, &ga, &gb);
    wait_until("both sides on RDMA across pair", || {
        a.stats().rdma_peers == 1 && b.stats().rdma_peers == 1
    });

    // Drive traffic over all three lanes so every lane on `a` is on `Transport::Rdma`.
    let ver = Versions::RELEASED.highest();
    let before = gb.count();
    for (i, lane) in Lane::ALL.into_iter().enumerate() {
        assert!(a.send(1, ver, make_msg(lane, 0, 0, 10 + i as u64, 48)));
    }
    wait_until("all three lanes delivered over RDMA", || {
        gb.count() >= before + 3 && a.stats().rdma_sent >= 3
    });

    let rdma_sent_before_panic = a.stats().rdma_sent;
    let panic_at = Instant::now();
    assert!(a.inject_rdma_poller_panic());

    wait_until("panicked poller drops rdma_peers to 0", || {
        a.stats().rdma_peers == 0
    });

    // `rdma()` must return immediately (well under 1 s, never waiting 5 s RPC_TIMEOUT)
    // and report the panic rather than forcing `PeerState::Tcp`.
    let t_stats = Instant::now();
    let snap = a.rdma();
    let stats_elapsed = t_stats.elapsed();
    assert!(
        stats_elapsed < Duration::from_millis(250),
        "rdma() took {stats_elapsed:?} after poller panic"
    );
    assert_eq!(snap.counters.panics, 1);
    assert!(snap.unavailable.is_some(), "{snap:?}");
    assert_eq!(snap.peers[0].state, PeerState::RequiredOnTcp);

    // Send new messages on all three lanes and confirm they arrive over TCP within
    // HANDOVER_BOUND + margin.
    let count_before_tcp = gb.count();
    for (i, lane) in Lane::ALL.into_iter().enumerate() {
        assert!(a.send(1, ver, make_msg(lane, 0, 0, 100 + i as u64, 48)));
    }
    let deadline = panic_at + HANDOVER_BOUND + Duration::from_millis(400);
    while Instant::now() < deadline && gb.count() < count_before_tcp + 3 {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        gb.count(),
        count_before_tcp + 3,
        "all three lanes must resume sending over TCP within HANDOVER_BOUND + margin"
    );
    assert_eq!(
        a.stats().rdma_sent,
        rdma_sent_before_panic,
        "post-panic traffic must travel over TCP, not RDMA"
    );

    a.stop();
    b.stop();
}
