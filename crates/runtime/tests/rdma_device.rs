//! Runtime RDMA integration tests over a real verbs device discovered at run
//! time (such as SoftRoCE or InfiniBand/RoCE hardware). No device name or IP
//! address is hardcoded here. When no usable device is present, each test
//! prints `"skipped: no RDMA device"` and returns unless
//! `ZR_RDMA_DEVICE=required` is set, in which case it fails.

#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::rdma::control::{message_lane, message_partition};
use zero_rs_runtime::rdma::select::{PeerState, RdmaMode};
use zero_rs_runtime::{
    GroupConfig, Inbound, LinkConfig, Outcome, PeerLinks, RdmaConfig, Runtime, TcpLinks,
};
use zr_cluster::Versions;
use zr_core::{IdemKey, RoutingSeed};
use zr_io::rdma::frame::Lane;
use zr_io::rdma::net::{self, Sysfs};
use zr_io::rdma::verbs::{GidKind, LibVerbs, LinkLayer, Verbs};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const CLUSTER: u64 = 0x5566_7788_1122_3344;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([11; 16]);
const WAIT_LIMIT: Duration = Duration::from_secs(20);

const TAG_PROTO: u8 = 1;
const TAG_CTRL: u8 = 9;
const TAG_BULK: u8 = 10;

struct Discovered {
    name: String,
    bind_ip: IpAddr,
    software: bool,
}

fn discover_device(test: &str) -> Option<Discovered> {
    match find_device() {
        Ok(dev) => {
            println!(
                "fact: {test} using device {} (software={}) on {}",
                dev.name, dev.software, dev.bind_ip
            );
            Some(dev)
        }
        Err(why) => {
            let required = std::env::var("ZR_RDMA_DEVICE").is_ok_and(|v| v == "required");
            assert!(
                !required,
                "{test}: no RDMA device ({why}), and ZR_RDMA_DEVICE=required"
            );
            println!("skipped: no RDMA device ({why}): {test}");
            None
        }
    }
}

fn find_device() -> Result<Discovered, String> {
    let verbs = LibVerbs::load().map_err(|why| why.to_string())?;
    let names = verbs.device_names().map_err(|why| why.to_string())?;
    let sysfs = Sysfs::system();
    let mut software_fallback: Option<Discovered> = None;

    for name in names {
        let Ok(ctx) = verbs.open(&name) else {
            continue;
        };
        let Ok(facts) = verbs.query_device(&ctx) else {
            let _ = verbs.close(ctx);
            continue;
        };
        if facts.iwarp {
            let _ = verbs.close(ctx);
            continue;
        }
        let is_sw = net::software_signs(&sysfs, &name, facts.vendor_id).is_software();
        let mut found_ip: Option<IpAddr> = None;
        for port in 1..=facts.ports {
            let Ok(pf) = verbs.query_port(&ctx, port) else {
                continue;
            };
            if !pf.active() {
                continue;
            }
            let Ok(gids) = verbs.gids(&ctx, port) else {
                continue;
            };
            let ip = match pf.link_layer {
                LinkLayer::Ethernet => gids
                    .iter()
                    .filter(|g| g.kind == GidKind::RoceV2)
                    .chain(gids.iter().filter(|g| g.kind == GidKind::RoceV1))
                    .find_map(|g| {
                        let addr = Ipv6Addr::from(g.raw).to_ipv4_mapped().map(IpAddr::V4)?;
                        let iface = net::interface_of(addr).ok()??;
                        net::choose_gid(&gids, pf.link_layer, &iface, addr, &sysfs)?;
                        TcpListener::bind((addr, 0)).ok()?;
                        Some(addr)
                    }),
                LinkLayer::InfiniBand | LinkLayer::Unspecified => None,
            };
            if ip.is_some() {
                found_ip = ip;
                break;
            }
        }
        let _ = verbs.close(ctx);
        if let Some(bind_ip) = found_ip {
            let dev = Discovered {
                name,
                bind_ip,
                software: is_sw,
            };
            if !is_sw {
                return Ok(dev);
            }
            if software_fallback.is_none() {
                software_fallback = Some(dev);
            }
        }
    }

    software_fallback
        .ok_or_else(|| "no active RoCE port with a bindable local IPv4 address".to_owned())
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
        thread::sleep(Duration::from_millis(5));
    }
    assert!(cond(), "timed out waiting for: {what}");
}

fn verify_exact_stream(messages: &[Bytes], sender: u16, expected_count: usize) {
    assert_eq!(messages.len(), expected_count, "message count mismatch");
    let mut seen = HashSet::with_capacity(expected_count);
    let mut proto = Vec::new();
    let mut ctrl = Vec::new();
    let mut bulk: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    for m in messages {
        assert_eq!(msg_sender(m), sender);
        let seq = msg_seq(m);
        assert!(seen.insert(seq), "duplicate message seq {seq}");
        for (i, &byte) in m[23..].iter().enumerate() {
            assert_eq!(
                byte,
                (seq as u8).wrapping_add((i & 0xff) as u8),
                "payload mismatch at byte {i} of seq {seq}"
            );
        }
        match message_lane(m) {
            Lane::Protocol => proto.push(seq),
            Lane::Control => ctrl.push(seq),
            Lane::Bulk => bulk.entry(message_partition(m)).or_default().push(seq),
        }
    }
    for w in proto.windows(2) {
        assert!(w[0] < w[1], "protocol order violated: {proto:?}");
    }
    for w in ctrl.windows(2) {
        assert!(w[0] < w[1], "control order violated: {ctrl:?}");
    }
    for (part, seqs) in bulk {
        for w in seqs.windows(2) {
            assert!(
                w[0] < w[1],
                "bulk partition {part} order violated: {seqs:?}"
            );
        }
    }
}

#[test]
fn tcp_links_suite_over_rdma() {
    let Some(dev) = discover_device("tcp_links_suite_over_rdma") else {
        return;
    };
    let l0 = TcpListener::bind((dev.bind_ip, 0)).expect("bind 0");
    let l1 = TcpListener::bind((dev.bind_ip, 0)).expect("bind 1");
    let addrs = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    let cfg = LinkConfig {
        cluster_id: CLUSTER,
        rdma: RdmaConfig {
            mode: RdmaMode::On,
            software: true,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    };
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg).unwrap();
    let b = TcpLinks::new(1, l1, addrs, cfg).unwrap();
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    let ver = Versions::RELEASED.highest();
    assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, 0, 16)));
    assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, 0, 16)));
    wait_until("both peers switch to RDMA", || {
        a.stats().rdma_peers == 1
            && b.stats().rdma_peers == 1
            && a.stats().rdma_switches >= 3
            && b.stats().rdma_switches >= 3
    });

    // Bidirectional inline, medium, and 100 KiB multi-fragment messages across all 3 classes.
    let mut sent_a = 1usize;
    let mut sent_b = 1usize;
    for seq in 1..=90u64 {
        let lane = Lane::ALL[(seq as usize) % 3];
        let part = (seq as u32) % 4;
        let extra = if seq.is_multiple_of(15) {
            100 * 1024
        } else if seq.is_multiple_of(5) {
            4 * 1024
        } else {
            32
        };
        assert!(a.send(1, ver, make_msg(lane, part, 0, seq, extra)));
        assert!(b.send(0, ver, make_msg(lane, part, 1, seq, extra)));
        sent_a += 1;
        sent_b += 1;
        if seq.is_multiple_of(15) {
            thread::sleep(Duration::from_millis(2));
        }
    }

    wait_until("all bidirectional RDMA messages delivered", || {
        gb.count() == sent_a && ga.count() == sent_b
    });
    verify_exact_stream(&gb.snapshot(), 0, sent_a);
    verify_exact_stream(&ga.snapshot(), 1, sent_b);

    let sa = a.stats();
    let sb = b.stats();
    assert!(sa.rdma_sent >= 80, "expected RDMA sends: {sa:?}");
    assert!(sb.rdma_received >= 80, "expected RDMA receives: {sb:?}");
    assert_eq!(sa.rdma_lost, 0);
    assert_eq!(sb.rdma_lost, 0);
    assert_eq!(
        sa.direct_send_attempts,
        sa.direct_send_hits + sa.direct_send_partial + sa.direct_send_fallbacks
    );
    println!(
        "fact: tcp_links_suite_over_rdma sent={} rdma_sent={} direct_hits={}",
        sa.sent, sa.rdma_sent, sa.direct_send_hits
    );

    a.stop();
    b.stop();
}

#[test]
fn cluster_over_rdma() {
    let Some(dev) = discover_device("cluster_over_rdma") else {
        return;
    };
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind((dev.bind_ip, 0)).expect("bind listener"))
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let link_cfg = LinkConfig {
        cluster_id: CLUSTER,
        rdma: RdmaConfig {
            mode: RdmaMode::On,
            software: true,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    };

    let mut links = Vec::with_capacity(3);
    let mut nodes = Vec::with_capacity(3);
    for (i, listener) in listeners.into_iter().enumerate() {
        let me = i as u16;
        let l = Arc::new(TcpLinks::new(me, listener, addrs.clone(), link_cfg).unwrap());
        let mut g = GroupConfig::new(CLUSTER, me, 3, GROUP_SEED);
        g.new_group = true;
        let peer_links = Arc::clone(&l);
        let rt = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .group(g, peer_links)
            .start()
            .unwrap();
        links.push(l);
        nodes.push(rt);
    }

    wait_until("3-node group opens RDMA sessions", || {
        links.iter().all(|l| l.stats().rdma_peers == 2)
    });

    // Commit deposits across keys covering multiple partitions.
    let keys = ["alice", "bob", "carol", "dave", "erin", "frank"];
    let mut expected: BTreeMap<&str, u64> = BTreeMap::new();
    let mut idem = 1u128;
    for round in 1..=10u64 {
        for &key in &keys {
            let amount = round * 7;
            let deadline = Instant::now() + WAIT_LIMIT;
            let mut committed = false;
            while Instant::now() < deadline && !committed {
                for rt in &nodes {
                    let out = rt
                        .handle()
                        .command_once(key, IdemKey(idem), Command::Deposit(amount))
                        .wait();
                    if let Outcome::Accepted {
                        reply: Balance(_), ..
                    } = out
                    {
                        committed = true;
                        break;
                    }
                }
                if !committed {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            assert!(committed, "deposit failed for {key} round {round}");
            *expected.entry(key).or_insert(0) += amount;
            idem += 1;
        }
    }

    for (&key, &want) in &expected {
        let deadline = Instant::now() + WAIT_LIMIT;
        let mut got_balance = None;
        while Instant::now() < deadline && got_balance.is_none() {
            for rt in &nodes {
                let out = rt.handle().query(key, Query::Balance).wait();
                if let Outcome::Answer {
                    answer: Answer(b), ..
                } = out
                {
                    got_balance = Some(b);
                    break;
                }
            }
            if got_balance.is_none() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(got_balance, Some(want), "balance mismatch for {key}");
    }

    let total_rdma_sent: u64 = links.iter().map(|l| l.stats().rdma_sent).sum();
    let total_rdma_recv: u64 = links.iter().map(|l| l.stats().rdma_received).sum();
    assert!(total_rdma_sent > 0, "expected cluster RDMA sends");
    assert!(total_rdma_recv > 0, "expected cluster RDMA receives");
    println!(
        "fact: cluster_over_rdma total_rdma_sent={total_rdma_sent} total_rdma_received={total_rdma_recv}"
    );

    for rt in nodes {
        rt.shutdown();
    }
}

#[test]
fn default_path_over_the_software_device() {
    let Some(dev) = discover_device("default_path_over_the_software_device") else {
        return;
    };
    let l0 = TcpListener::bind((dev.bind_ip, 0)).expect("bind 0");
    let l1 = TcpListener::bind((dev.bind_ip, 0)).expect("bind 1");
    let addrs = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    let cfg = LinkConfig {
        cluster_id: CLUSTER,
        rdma: RdmaConfig {
            mode: RdmaMode::Auto,
            software: true,
            ..RdmaConfig::default()
        },
        ..LinkConfig::default()
    };
    let a = TcpLinks::new(0, l0, addrs.clone(), cfg).unwrap();
    let b = TcpLinks::new(1, l1, addrs, cfg).unwrap();
    let ga = Collector::new();
    let gb = Collector::new();
    a.start(ga.clone()).unwrap();
    b.start(gb.clone()).unwrap();

    // 1. Find, prove, measure the setup guard, and move onto RDMA.
    let ver = Versions::RELEASED.highest();
    assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, 0, 24)));
    assert!(b.send(0, ver, make_msg(Lane::Protocol, 0, 1, 0, 24)));
    wait_until("auto + software device reaches RDMA", || {
        a.stats().rdma_peers == 1
            && b.stats().rdma_peers == 1
            && a.stats().rdma_switches >= 3
            && b.stats().rdma_switches >= 3
    });
    let guard = a.rdma().peers[0]
        .guard
        .expect("setup guard measurement must be recorded");
    println!(
        "fact: guard rdma p50={}us p90={}us vs tcp p50={}us p90={}us (passed={}, software={})",
        guard.rdma_p50_ns / 1_000,
        guard.rdma_p90_ns / 1_000,
        guard.tcp_p50_ns / 1_000,
        guard.tcp_p90_ns / 1_000,
        guard.passed,
        dev.software,
    );

    let switches_before = a.stats().rdma_switches;
    let mut next_seq = 1u64;
    for _ in 0..40 {
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, next_seq, 64)));
        next_seq += 1;
    }
    wait_until("pre-fault RDMA messages delivered", || {
        gb.count() == next_seq as usize && a.stats().rdma_sent >= 20
    });

    // 2. Move one open queue pair to Error while sending continuously.
    assert!(a.fail_rdma_lane(1, 0), "expected active QP on class 0");
    for i in 0..120u64 {
        let lane = Lane::ALL[(i as usize) % 3];
        assert!(a.send(1, ver, make_msg(lane, (i as u32) % 2, 0, next_seq, 128)));
        next_seq += 1;
        if i.is_multiple_of(20) {
            thread::sleep(Duration::from_millis(2));
        }
    }

    wait_until("fallback triggered and all messages delivered", || {
        a.stats().rdma_fallbacks >= 1 && gb.count() == next_seq as usize
    });
    assert_eq!(a.stats().rdma_lost, 0, "expected lossless fallback");
    assert_eq!(b.stats().rdma_lost, 0, "expected lossless fallback");

    // 3. After the 1 s backoff, links return automatically to RDMA.
    wait_until("links return to RDMA after backoff", || {
        let sa = a.stats();
        let sb = b.stats();
        sa.rdma_peers == 1
            && sb.rdma_peers == 1
            && sa.rdma_switches > switches_before
            && a.rdma().peers[0].state == PeerState::Rdma
    });
    let sent_before_return = a.stats().rdma_sent;
    for _ in 0..30 {
        assert!(a.send(1, ver, make_msg(Lane::Protocol, 0, 0, next_seq, 48)));
        next_seq += 1;
    }
    wait_until("post-return RDMA messages delivered", || {
        gb.count() == next_seq as usize && a.stats().rdma_sent > sent_before_return
    });

    verify_exact_stream(&gb.snapshot(), 0, next_seq as usize);
    let final_stats = a.stats();
    println!(
        "fact: default_path_over_the_software_device switches={} fallbacks={} resent={} lost={}",
        final_stats.rdma_switches,
        final_stats.rdma_fallbacks,
        final_stats.rdma_resent,
        final_stats.rdma_lost,
    );

    a.stop();
    b.stop();
}
