//! End-to-end runtime verification of multi-topic `App::publish`, byte-level
//! placement-key isolation between two scopes sharing one partition, follower
//! catch-up, and mismatch counter propagation (standalone and replicated).

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, GroupConfig, Handle, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    Subscription,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact, Lsn, PartitionId,
    PartitionRule, Position, Publish, QueryCtx, RoutingSeed,
};
use zr_io::{Faults, SimClock, SimDisk};

const LONG: Duration = Duration::from_secs(20);
const SEED: RoutingSeed = RoutingSeed::from_bytes([29; 16]);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Emit {
    topic: Vec<u8>,
    body: Vec<u8>,
}

fn emit(topic: impl AsRef<[u8]>, body: impl AsRef<[u8]>) -> Emit {
    Emit {
        topic: topic.as_ref().to_vec(),
        body: body.as_ref().to_vec(),
    }
}

struct MultiTopicApp;

impl App for MultiTopicApp {
    type Command = Vec<Vec<Emit>>;
    type Query = ();
    type Fact = Vec<Emit>;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<(), ()> {
        facts.extend(command.iter().cloned());
        Ok(())
    }

    fn apply(&self, state: &mut u64, _fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
        *state += 1;
    }

    fn query(&self, _state: &u64, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, _key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        for item in fact {
            out.push(&item.topic, &item.body);
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(fact.len() as u32).to_le_bytes());
        for item in fact {
            out.extend_from_slice(&(item.topic.len() as u32).to_le_bytes());
            out.extend_from_slice(&item.topic);
            out.extend_from_slice(&(item.body.len() as u32).to_le_bytes());
            out.extend_from_slice(&item.body);
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        fn take_u32(rest: &mut &[u8]) -> Result<usize, CodecError> {
            if rest.len() < 4 {
                return Err(CodecError::new("truncated u32"));
            }
            let (head, tail) = rest.split_at(4);
            *rest = tail;
            let arr: [u8; 4] = head.try_into().map_err(|_| CodecError::new("bad u32"))?;
            Ok(u32::from_le_bytes(arr) as usize)
        }
        fn take_bytes(rest: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
            let len = take_u32(rest)?;
            if rest.len() < len {
                return Err(CodecError::new("truncated bytes"));
            }
            let (head, tail) = rest.split_at(len);
            *rest = tail;
            Ok(head.to_vec())
        }
        let mut rest = bytes;
        let count = take_u32(&mut rest)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let topic = take_bytes(&mut rest)?;
            let body = take_bytes(&mut rest)?;
            out.push(Emit { topic, body });
        }
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes"));
        }
        Ok(DecodeOutcome::Value(out))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn expect_subscribed(sub: &mut Subscription<MultiTopicApp>) {
    match sub.recv_timeout(LONG) {
        Ok(Some(Outcome::Subscribed { .. })) => {}
        other => panic!("expected Subscribed, got {other:?}"),
    }
}

fn recv_pushes(sub: &mut Subscription<MultiTopicApp>, count: usize) -> Vec<(Lsn, Fact, Vec<u8>)> {
    let mut got = Vec::with_capacity(count);
    for _ in 0..count {
        match sub.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, body, .. })) => {
                got.push((place.lsn(), place.fact(), body.to_vec()));
            }
            other => panic!("expected Push ({}/{count}), got {other:?}", got.len()),
        }
    }
    got
}

fn accept(handle: &Handle<MultiTopicApp>, key: &str, cmd: Vec<Vec<Emit>>) -> Position {
    match handle.command(key, cmd).wait() {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted, got {other:?}"),
    }
}

fn wait_mismatches(handle: &Handle<MultiTopicApp>, partition: PartitionId, expected: u64) {
    let deadline = Instant::now() + LONG;
    loop {
        let stats = handle.stats(partition).wait().unwrap();
        if stats.publish_topic_mismatches == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for publish_topic_mismatches == {expected}, got {}",
            stats.publish_topic_mismatches
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Finds two distinct two-field placement keys (`tenant/scope`) routed to the
/// same partition.
fn colliding_scopes(handle: &Handle<MultiTopicApp>) -> (PartitionId, String, String) {
    let scope_a = "acme/s0".to_string();
    let part = handle.partition_of(format!("{scope_a}/cmd").as_bytes());
    let scope_b = (1..)
        .map(|i| format!("beta/s{i}"))
        .find(|s| handle.partition_of(format!("{s}/cmd").as_bytes()) == part)
        .unwrap();
    assert_ne!(scope_a, scope_b);
    (part, scope_a, scope_b)
}

#[test]
fn standalone_runtime_delivers_multi_topic_and_blocks_cross_scope_live_and_catch_up() {
    let rule = PartitionRule::prefix(b'/', 2).unwrap();
    let runtime = Runtime::builder(MultiTopicApp)
        .partitions(4)
        .partition_rule(rule)
        .storage(DirStorage::new(disk().dir("data")).routing_seed(SEED))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let (part, scope_a, scope_b) = colliding_scopes(&handle);

    let topic_orders = format!("{scope_a}/orders");
    let topic_audit = format!("{scope_a}/audit");
    let topic_b = format!("{scope_b}/orders");
    assert_eq!(handle.partition_of(topic_orders.as_bytes()), part);
    assert_eq!(handle.partition_of(topic_audit.as_bytes()), part);
    assert_eq!(handle.partition_of(topic_b.as_bytes()), part);

    let mut sub_orders = handle.subscribe(topic_orders.as_str());
    let mut sub_audit = handle.subscribe(topic_audit.as_str());
    let mut sub_b = handle.subscribe(topic_b.as_str());
    expect_subscribed(&mut sub_orders);
    expect_subscribed(&mut sub_audit);
    expect_subscribed(&mut sub_b);

    // Command 1 under scope A publishes to both scope-A topics AND tries to leak to scope B.
    let p1 = accept(
        &handle,
        &format!("{scope_a}/cmd/1"),
        vec![
            vec![
                emit(&topic_orders, b"o1"),
                emit(&topic_audit, b"a1"),
                emit(&topic_b, b"leak-1"),
            ],
            vec![emit(&topic_orders, b"o2")],
        ],
    );
    // Command 2 under scope A emits to audit and tries a second leak to scope B.
    let p2 = accept(
        &handle,
        &format!("{scope_a}/cmd/2"),
        vec![vec![emit(&topic_audit, b"a2"), emit(&topic_b, b"leak-2")]],
    );
    // Sentinel on scope B confirms neither earlier leak reached `sub_b`.
    let p3 = accept(
        &handle,
        &format!("{scope_b}/cmd/1"),
        vec![vec![emit(&topic_b, b"sentinel")]],
    );
    assert_eq!(
        (p1.partition, p2.partition, p3.partition),
        (part, part, part)
    );

    let want_orders = vec![
        (p1.lsn, Fact::index(0), b"o1".to_vec()),
        (p1.lsn, Fact::index(1), b"o2".to_vec()),
    ];
    let want_audit = vec![
        (p1.lsn, Fact::index(0), b"a1".to_vec()),
        (p2.lsn, Fact::index(0), b"a2".to_vec()),
    ];
    let want_b = vec![(p3.lsn, Fact::index(0), b"sentinel".to_vec())];

    assert_eq!(recv_pushes(&mut sub_orders, 2), want_orders);
    assert_eq!(recv_pushes(&mut sub_audit, 2), want_audit);
    assert_eq!(recv_pushes(&mut sub_b, 1), want_b);
    wait_mismatches(&handle, part, 2);

    // Background follower catch-up from the start of the partition.
    let start = Position {
        partition: part,
        lsn: Lsn(0),
    };
    let mut cu_orders = handle.subscribe_after(topic_orders.as_str(), start);
    let mut cu_audit = handle.subscribe_after(topic_audit.as_str(), start);
    let mut cu_b = handle.subscribe_after(topic_b.as_str(), start);
    expect_subscribed(&mut cu_orders);
    expect_subscribed(&mut cu_audit);
    expect_subscribed(&mut cu_b);

    assert_eq!(recv_pushes(&mut cu_orders, 2), want_orders);
    assert_eq!(recv_pushes(&mut cu_audit, 2), want_audit);
    assert_eq!(recv_pushes(&mut cu_b, 1), want_b);

    // At least one catch-up decode of scope A folded its 2 mismatches into EngineStats
    // (cohort sharing may decode scope A once -> +2, or separately -> +4).
    let deadline = Instant::now() + LONG;
    loop {
        let count = handle.stats(part).wait().unwrap().publish_topic_mismatches;
        if count >= 4 {
            assert!(
                count == 4 || count == 6,
                "unexpected mismatch count: {count}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "catch-up mismatches were not folded into EngineStats (got {count})"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    runtime.shutdown();
}

struct NoPeers;

impl PeerLinks for NoPeers {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
        false
    }

    fn stop(&self) {}
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20_000_000;
    c.election_timeout = 300_000_000;
    c.request_timeout = 50_000_000;
}

#[test]
fn replicated_group_threads_partition_rule_for_live_and_catch_up_topics() {
    let rule = PartitionRule::prefix(b'/', 1).unwrap();
    let mut cfg = GroupConfig::new(11, 0, 1, SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let runtime = Runtime::builder(MultiTopicApp)
        .partitions(1)
        .partition_rule(rule)
        .storage(DirStorage::new(disk().dir("node")))
        .group(cfg, Arc::new(NoPeers))
        .start()
        .unwrap();
    let handle = runtime.handle();

    // Wait for single-node primary promotion.
    let deadline = Instant::now() + LONG;
    while !matches!(
        handle.command("warm/init", vec![]).wait(),
        Outcome::Accepted { .. }
    ) {
        assert!(Instant::now() < deadline, "group never promoted");
        std::thread::sleep(Duration::from_millis(2));
    }

    let mut sub_a = handle.subscribe("alpha/t1");
    let mut sub_b = handle.subscribe("beta/t1");
    expect_subscribed(&mut sub_a);
    expect_subscribed(&mut sub_b);

    let p1 = accept(
        &handle,
        "alpha/cmd",
        vec![vec![emit("alpha/t1", b"ok"), emit("beta/t1", b"blocked")]],
    );
    let p2 = accept(&handle, "beta/cmd", vec![vec![emit("beta/t1", b"done")]]);

    assert_eq!(
        recv_pushes(&mut sub_a, 1),
        vec![(p1.lsn, Fact::index(0), b"ok".to_vec())]
    );
    assert_eq!(
        recv_pushes(&mut sub_b, 1),
        vec![(p2.lsn, Fact::index(0), b"done".to_vec())]
    );
    wait_mismatches(&handle, 0, 1);

    let start = Position {
        partition: 0,
        lsn: Lsn(0),
    };
    let mut cu_a = handle.subscribe_after("alpha/t1", start);
    let mut cu_b = handle.subscribe_after("beta/t1", start);
    expect_subscribed(&mut cu_a);
    expect_subscribed(&mut cu_b);
    assert_eq!(
        recv_pushes(&mut cu_a, 1),
        vec![(p1.lsn, Fact::index(0), b"ok".to_vec())]
    );
    assert_eq!(
        recv_pushes(&mut cu_b, 1),
        vec![(p2.lsn, Fact::index(0), b"done".to_vec())]
    );
    wait_mismatches(&handle, 0, 2);

    runtime.shutdown();
}
