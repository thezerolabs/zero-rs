//! Three servers whose runtimes are the replicas of one group, on the
//! loopback interface, and the clients that talk to them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{Protocol, Server};
use zr_client::{Client, GroupClient, Message, RefusalCode, Reply};
use zr_runtime::{GroupConfig, Inbound, LinkConfig, PeerLinks, ReplicaConfig, Runtime, TcpLinks};
use zr_testkit::Ledger;
use zr_wire::{ClientCodec, ClientConfig, ClientEvent};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// How long a test waits for the group to settle on a primary, or looks
/// for a try in which the group kept its primary: a slow machine can keep
/// the group choosing for longer than the patience of one wait, as each
/// replica it leaves unrun for an election timeout starts choosing again.
/// Only a group that never settles that long should end such a wait.
const SETTLE: Duration = Duration::from_secs(90);

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

struct Node {
    server: Server,
    runtime: Runtime<Ledger>,
}

impl Node {
    fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

/// A new group of three nodes of two partitions each, and the addresses
/// their servers listen at for the native protocol.
fn group() -> (Vec<Option<Node>>, Vec<SocketAddr>) {
    group_over(|_, links| Arc::new(links))
}

/// As [`group`], with each node's links made by `over` from the node's
/// number and its plain links.
fn group_over(
    over: impl Fn(u16, TcpLinks) -> Arc<dyn PeerLinks>,
) -> (Vec<Option<Node>>, Vec<SocketAddr>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut addrs = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links = TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(5, me, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .group(cfg, over(me, links))
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .start()
            .unwrap();
        addrs.push(server.addr(Protocol::Native).unwrap());
        nodes.push(Some(Node { server, runtime }));
    }
    (nodes, addrs)
}

/// Links that carry nothing to replica `deaf` until `heard` is set, so that
/// it hears nothing of its group until then, as a replica that a loaded
/// machine leaves unrun while the others choose a primary. What they do not
/// carry is dropped, as a network drops it: the replicas send again what
/// matters.
struct Deaf {
    links: TcpLinks,
    deaf: u16,
    heard: Arc<AtomicBool>,
}

impl PeerLinks for Deaf {
    fn start(&self, inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if to == self.deaf && !self.heard.load(Ordering::SeqCst) {
            return false;
        }
        self.links.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn stop(&self) {
        self.links.stop();
    }
}

fn balance(reply: &Reply) -> Option<u64> {
    match reply {
        Reply::Accepted { body, .. } | Reply::Answer { body, .. } => {
            std::str::from_utf8(body).ok()?.parse().ok()
        }
        _ => None,
    }
}

/// The node that answers a query for `key`: the primary of its partition.
fn primary_of(addrs: &[SocketAddr], key: &str) -> usize {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(Instant::now() < deadline, "no node answered for {key}");
        for (at, addr) in addrs.iter().enumerate() {
            let Ok(mut client) = Client::connect(addr) else {
                continue;
            };
            client.set_read_timeout(Some(PATIENCE)).unwrap();
            if let Ok(Reply::Answer { .. }) = client.query("balance", key.to_owned(), "") {
                return at;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Sends `message` as a zero-rs 0.2 client would: the preface and the
/// message, and no word about which refusal codes it reads.
fn as_older_client(addr: SocketAddr, message: Message) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut codec = ClientCodec::new(ClientConfig::default());
    let request = codec.request(message).unwrap();
    stream.write_all(codec.output()).unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "the server closed the connection");
        let mut input = &buf[..n];
        while let Some(event) = codec.receive(&mut input).unwrap() {
            if let ClientEvent::Outbound(outbound) = event
                && outbound.request == request
            {
                return outbound.reply;
            }
        }
    }
}

/// Checks what `backup` tells a client that sends it a command, once it
/// has heard of the view that `primary` leads: a client that reads
/// `NotLeader` is told the primary, and an older client is told that the
/// replica stopped, with the primary named in the detail.
///
/// Until it has heard of that view, a backup names no primary, as it must
/// not name one it does not know: the primary forms its view with the other
/// backup and answers before this one need have heard of it, and a loaded
/// machine can leave this one's thread unrun for a while. It is asked again
/// at once until it names one, each answer pacing the next question, and
/// `unheard` is called each time it names none.
fn backup_names_the_primary(
    addrs: &[SocketAddr],
    primary: usize,
    backup: usize,
    mut unheard: impl FnMut(),
) {
    let mut client = Client::connect(addrs[backup]).unwrap();
    let deadline = Instant::now() + SETTLE;
    let refusal = loop {
        match client.command("deposit", "alice", "1").unwrap() {
            Reply::Refused(refusal)
                if refusal.code == RefusalCode::NotLeader
                    && refusal.leader.is_none()
                    && Instant::now() < deadline =>
            {
                unheard();
            }
            Reply::Refused(refusal) => break refusal,
            other => panic!("a backup took a command: {other:?}"),
        }
    };
    assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
    assert_eq!(
        refusal.leader.map(usize::from),
        Some(primary),
        "{refusal:?}"
    );

    match as_older_client(addrs[backup], Message::command(0, "deposit", "alice", "1")) {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Stopped);
            assert_eq!(refusal.leader, None);
            assert!(
                refusal.detail.contains(&format!("replica {primary}")),
                "{}",
                refusal.detail
            );
        }
        other => panic!("a backup took a command: {other:?}"),
    }
}

#[test]
fn a_backup_names_the_primary_to_a_client_that_reads_it_and_tells_an_older_one_it_stopped() {
    let (nodes, addrs) = group();
    let primary = primary_of(&addrs, "alice");
    let backup = (primary + 1) % 3;
    backup_names_the_primary(&addrs, primary, backup, || {});
    // The primary answers either kind of client.
    let reply = as_older_client(addrs[primary], Message::query(0, "balance", "alice", ""));
    assert_eq!(balance(&reply), Some(0));
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

/// The order that the test above meets now and then on a loaded machine,
/// made to happen every time: the primary answers before a backup has
/// heard of its view, and the client asks that backup then.
#[test]
fn a_backup_asked_before_it_has_heard_of_the_primary_names_it_once_it_has() {
    let deaf = 2;
    let heard = Arc::new(AtomicBool::new(false));
    let (nodes, addrs) = group_over(|_, links| {
        Arc::new(Deaf {
            links,
            deaf,
            heard: heard.clone(),
        })
    });
    // The other two choose a primary without it.
    let primary = primary_of(&addrs, "alice");
    assert_ne!(primary, usize::from(deaf));
    let mut unheard = 0;
    backup_names_the_primary(&addrs, primary, usize::from(deaf), || {
        unheard += 1;
        heard.store(true, Ordering::SeqCst);
    });
    assert!(unheard > 0, "the backup was not asked before it had heard");
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

/// Sends a message that is safe to send again until a node takes it, for
/// `SETTLE` at the most. It is sent again while a node refuses it for want
/// of a primary, or because it is the new primary and still taking over,
/// and after an error, which a slow machine brings about when it leaves a
/// request unanswered while the group chooses a new primary: a slow
/// machine can have the group choose a new primary at any time. Returns
/// the reply, and what kept the message from being taken each time before:
/// each refusal, with the node it named as the primary if it named one,
/// and each error, after which nobody knows whether the message was taken.
///
/// What is sent is safe to send again, so the client sends it on to the
/// primary a refusal names, if that is another node than the one it sent
/// to: such a refusal reaches the caller only after a hop.
fn until_taken(
    group: &mut GroupClient,
    mut send: impl FnMut(&mut GroupClient) -> std::io::Result<Reply>,
) -> (Reply, Vec<String>) {
    let deadline = Instant::now() + SETTLE;
    let mut untaken = Vec::new();
    loop {
        let (node, hops) = (group.node(), group.hops());
        match send(group) {
            Ok(Reply::Refused(refusal))
                if matches!(
                    refusal.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded
                ) =>
            {
                if refusal.code == RefusalCode::NotLeader
                    && let Some(leader) = refusal.leader
                {
                    assert!(
                        group.hops() > hops || usize::from(leader) == node,
                        "the client handed back a refusal from node {node} naming the primary \
                         {leader} without sending on there"
                    );
                }
                untaken.push(format!("{:?} naming {:?}", refusal.code, refusal.leader));
            }
            Ok(reply) => return (reply, untaken),
            Err(error) => untaken.push(format!("{:?}", error.kind())),
        }
        assert!(
            Instant::now() < deadline,
            "no node took the message: {untaken:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The rounds each node has committed as the primary of `partition`. A
/// node counts a round only while it is the primary. A node that has
/// stopped has none.
fn rounds(nodes: &[Option<Node>], partition: u32) -> Vec<u64> {
    nodes
        .iter()
        .map(|node| {
            node.as_ref().map_or(0, |node| {
                node.runtime
                    .handle()
                    .stats_snapshot(partition)
                    .and_then(|stats| stats.group)
                    .expect("a node counts what its replica of each partition does")
                    .hand
                    .rounds
            })
        })
        .collect()
}

#[test]
fn a_group_client_follows_the_hint_in_one_hop_and_finds_the_next_primary() {
    let (mut nodes, addrs) = group();
    // Sent first to a backup, the client follows the backup's hint to the
    // primary in one hop, and from then on sends straight there. That is
    // so while every node knows the primary and keeps it, which a slow
    // machine need not let them: a backup may not yet have heard from the
    // primary the group chose, or, left unrun for an election timeout, may
    // start choosing another, and the group may choose its first primary
    // again after others. A try in which any of that happened shows it
    // without asking the client under test: a refusal for want of a
    // primary, from a new primary still taking over, or naming a primary
    // that a node no longer is, reaches the caller, or a request goes
    // unanswered; another node commits a round as the primary of the key's
    // partition, which only a primary counts; or the node that answers
    // queries for the key after the try is not the one that did before it.
    // Such a try proves nothing about the hops, and is made again with a
    // new client. Every deposit is checked in every try, each sent again
    // with its key until a node takes it, which carries it out once.
    let partition = nodes[0]
        .as_ref()
        .unwrap()
        .runtime
        .handle()
        .partition_of(b"bob");
    const MAX_TRIES: usize = 8;
    const MAX_ABSORBED_VIEW_CHANGES: u64 = 6;
    let view_changes_now = |nodes: &[Option<Node>]| -> Vec<u64> {
        nodes
            .iter()
            .map(|node| {
                node.as_ref()
                    .and_then(|n| n.runtime.election_stats(partition))
                    .map_or(0, |(_, vc, _)| vc)
            })
            .collect()
    };
    let start_view_changes = view_changes_now(&nodes);
    let deadline = Instant::now() + SETTLE;
    let mut sum = 0;
    let mut last = String::new();
    let mut tries = 0;
    let mut absorbed_retries = 0usize;
    let (mut group, primary) = loop {
        assert!(
            Instant::now() < deadline,
            "the group changed its primary in each of {tries} tries; the last: {last}"
        );
        tries += 1;
        let primary = primary_of(&addrs, "bob");
        let before = rounds(&nodes, partition);
        let mut group = GroupClient::new(addrs.clone());
        group.set_read_timeout(Some(PATIENCE)).unwrap();
        group.set_node((primary + 1) % 3);
        let mut untaken = Vec::new();
        for i in 1..=10u64 {
            sum += i;
            let key = group.new_key();
            let (reply, before_taken) = until_taken(&mut group, |group| {
                group.command_idem("deposit", "bob", i.to_string(), key)
            });
            assert_eq!(balance(&reply), Some(sum), "{reply:?}");
            untaken.extend(before_taken);
        }
        absorbed_retries += untaken.len();
        let after = primary_of(&addrs, "bob");
        let during = rounds(&nodes, partition);
        let elsewhere = (0..3).any(|node| node != primary && during[node] != before[node]);
        if untaken.is_empty() && !elsewhere && after == primary {
            // The primary took the deposits, so the rounds read are those
            // that move.
            assert!(
                during[primary] > before[primary],
                "the primary {primary} took ten deposits but counted no round: \
                 {before:?} then {during:?}"
            );
            break (group, primary);
        }
        last = format!(
            "primary {primary} then {after}, not taken at once {untaken:?}, rounds as the primary \
             {before:?} then {during:?}, {} hops",
            group.hops()
        );
    };
    let end_view_changes = view_changes_now(&nodes);
    let absorbed_view_changes = end_view_changes
        .iter()
        .zip(&start_view_changes)
        .map(|(end, start)| end.saturating_sub(*start))
        .max()
        .unwrap_or(0);
    println!(
        "group hint test: tries={tries} absorbed_retries={absorbed_retries} \
         absorbed_view_changes={absorbed_view_changes}"
    );
    assert!(
        tries <= MAX_TRIES,
        "group hint test needed {tries} tries (max {MAX_TRIES}); last={last}"
    );
    assert!(
        absorbed_view_changes <= MAX_ABSORBED_VIEW_CHANGES,
        "group hint test absorbed {absorbed_view_changes} view changes (max {MAX_ABSORBED_VIEW_CHANGES})"
    );
    assert_eq!(group.hops(), 1, "one hop, then straight to the primary");
    assert_eq!(group.node(), primary);

    // The primary goes. A deposit sent again with its key until it is
    // taken is carried out once.
    nodes[primary].take().unwrap().stop();
    let key = group.new_key();
    let deadline = Instant::now() + SETTLE;
    let reply = loop {
        assert!(
            Instant::now() < deadline,
            "no other node became the primary"
        );
        match group.command_idem("deposit", "bob", "100", key) {
            Ok(Reply::Accepted { body, position }) => break Reply::Accepted { body, position },
            Ok(Reply::Refused(refusal))
                if matches!(
                    refusal.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded
                ) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(other) => panic!("unexpected reply {other:?}"),
            // The connection to the node that went is gone.
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    assert_eq!(balance(&reply), Some(sum + 100));
    assert_ne!(group.node(), primary);
    // The two nodes left may choose a primary again meanwhile.
    let (again, _) = until_taken(&mut group, |group| {
        group.command_idem("deposit", "bob", "100", key)
    });
    assert_eq!(balance(&again), Some(sum + 100), "decided once");
    let (answer, _) = until_taken(&mut group, |group| group.query("balance", "bob", ""));
    assert_eq!(balance(&answer), Some(sum + 100));
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

fn single_node_fleet(cluster_id: u64, hold_only_p0: bool) -> (Node, SocketAddr) {
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let links = TcpLinks::new(0, peer_listener, vec![peer_addr], LinkConfig::default()).unwrap();
    let group_cfg = if hold_only_p0 {
        let mut cfg = GroupConfig::node(cluster_id, 0, GROUP_SEED);
        cfg.tune = quick;
        cfg
    } else {
        let mut cfg = GroupConfig::new(cluster_id, 0, 1, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        cfg
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .group(group_cfg, Arc::new(links))
        .start()
        .unwrap();
    if hold_only_p0 {
        let member = zr_runtime::Member::new(
            0,
            0,
            vec![zr_runtime::MemberAddress {
                use_kind: zr_runtime::AddressUse::Peer,
                address: peer_addr.to_string(),
            }],
        )
        .unwrap();
        let members = zr_runtime::Members::from_vec(vec![member]).unwrap();
        runtime.new_group(0, members).unwrap();
    }
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .tell_routing(0)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    (Node { server, runtime }, addr)
}

#[test]
fn two_single_node_fleets_enforce_cluster_id_pinning_in_group_and_affine_clients() {
    use zr_client::AffineClient;
    use zr_core::placement::{Address, Entry, Member, USE_CLIENT};

    // Start two live single-node fleets of different cluster_ids (101 and 202).
    // Fleet A holds only partition 0 so a request for partition 1 returns an
    // unheld `NotLeader` refusal.
    let (fleet_a, addr_a) = single_node_fleet(101, true);
    let (fleet_b, addr_b) = single_node_fleet(202, false);

    let handle_a = fleet_a.runtime.handle();
    let key_p0 = (0u64..)
        .map(|i| format!("fleet-pin-k-{i}"))
        .find(|k| handle_a.partition_of(k.as_bytes()) == 0)
        .unwrap();
    let key_p1 = (0u64..)
        .map(|i| format!("fleet-pin-k-{i}"))
        .find(|k| handle_a.partition_of(k.as_bytes()) == 1)
        .unwrap();
    drop(handle_a);

    // Wait for Fleet A's partition 0 and Fleet B's partitions 0 & 1 to settle.
    {
        let mut ready_a = GroupClient::new(vec![addr_a]).with_cluster(101);
        ready_a.set_read_timeout(Some(PATIENCE)).unwrap();
        let _ = until_taken(&mut ready_a, |g| g.query("balance", key_p0.clone(), ""));
        assert_eq!(ready_a.cluster_id(), Some(101));

        let mut ready_b = GroupClient::new(vec![addr_b]).with_cluster(202);
        ready_b.set_read_timeout(Some(PATIENCE)).unwrap();
        let _ = until_taken(&mut ready_b, |g| g.query("balance", key_p1.clone(), ""));
        assert_eq!(ready_b.cluster_id(), Some(202));
    }

    // 1. A GroupClient seeded with both fleets fails naming both cluster_ids
    //    (101 and 202) once both seeds report their hellos, and latches the
    //    failure for all subsequent calls (including calls back to seed 0).
    let mut mixed = GroupClient::new(vec![addr_a, addr_b]);
    mixed.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = mixed.query("balance", key_p0.clone(), "").unwrap();
    assert_eq!(mixed.cluster_id(), Some(101));
    mixed.set_node(1);
    let err = mixed
        .command("deposit", key_p1.clone(), "50")
        .expect_err("contacting seed 1 (202) after seed 0 (101) must fail");
    let text = err.to_string();
    assert!(
        text.contains("101") && text.contains("202"),
        "mixed-seed error must name both cluster_ids 101 and 202: {text}"
    );
    mixed.set_node(0);
    let err_again = mixed
        .query("balance", key_p0.clone(), "")
        .expect_err("all subsequent calls on mixed-seed GroupClient must fail immediately");
    assert!(
        err_again.to_string().contains("101") && err_again.to_string().contains("202"),
        "latched error must continue naming both cluster_ids: {err_again}"
    );

    // 2. A NotLeader that names the other fleet's address is not followed:
    //    GroupClient seeded only with Fleet A rejects Fleet B's hello before
    //    sending any command, bars `addr_b`, and leaves Fleet B untouched.
    let planted = Entry::new(
        1,
        0,
        1,
        Some(1),
        Some(1),
        vec![
            Member::new(
                1,
                0,
                vec![Address::new(USE_CLIENT, &addr_b.to_string()).unwrap()],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let mut client_a = GroupClient::new(vec![addr_a]);
    client_a.set_read_timeout(Some(PATIENCE)).unwrap();
    // Before `cluster_id` is pinned, pre-seeding a learned address outside
    // `nodes` is ignored (`allows_learned_addr == false`).
    client_a.update_route(&planted, false);
    assert_eq!(client_a.cluster_id(), None);
    let _ = client_a.query("balance", key_p0.clone(), "").unwrap();
    assert_eq!(client_a.cluster_id(), Some(101));

    // Now that `cluster_id = 101` is pinned, record the relayed route naming
    // Fleet B (`addr_b`) for unheld partition 1.
    client_a.update_route(&planted, false);
    let redirect_err = client_a
        .command("deposit", key_p1.clone(), "999")
        .expect_err("cross-fleet NotLeader target must fail hello cluster_id check");
    assert_eq!(redirect_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        redirect_err.to_string().contains("101") && redirect_err.to_string().contains("202"),
        "mismatch error must name expected 101 and actual 202: {redirect_err}"
    );
    // Subsequent call for partition 1 does not even dial barred `addr_b` (0 hops).
    let hops_before = client_a.hops();
    let refused = client_a.command("deposit", key_p1.clone(), "999").unwrap();
    assert!(
        matches!(refused, Reply::Refused(ref r) if r.code == RefusalCode::NotLeader),
        "barred cross-fleet address must not be retried as a hop target: {refused:?}"
    );
    assert_eq!(client_a.hops(), hops_before);

    // Verify Fleet B never executed either `deposit 50` or `deposit 999`.
    let mut verify_b = GroupClient::new(vec![addr_b]).with_cluster(202);
    verify_b.set_read_timeout(Some(PATIENCE)).unwrap();
    let bal_b = verify_b.query("balance", key_p1.clone(), "").unwrap();
    assert_eq!(balance(&bal_b), Some(0));

    // 3. Explicit `with_cluster(101)` refuses Fleet B (`202`) on GroupClient,
    //    AffineClient, and Client without executing commands.
    let mut pinned_wrong = GroupClient::new(vec![addr_b]).with_cluster(101);
    pinned_wrong.set_read_timeout(Some(PATIENCE)).unwrap();
    let wrong_err = pinned_wrong
        .command("deposit", key_p1.clone(), "77")
        .expect_err("GroupClient::with_cluster(101) must refuse fleet 202");
    assert_eq!(wrong_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(wrong_err.to_string().contains("101") && wrong_err.to_string().contains("202"));

    let affine_err = AffineClient::connect_timeout(&addr_b, PATIENCE)
        .unwrap()
        .with_cluster(101)
        .expect_err("AffineClient::with_cluster(101) must refuse fleet 202");
    assert_eq!(affine_err.kind(), std::io::ErrorKind::PermissionDenied);

    let single_err = Client::connect_timeout(&addr_b, PATIENCE)
        .unwrap()
        .with_cluster(101)
        .expect_err("Client::with_cluster(101) must refuse fleet 202");
    assert_eq!(single_err.kind(), std::io::ErrorKind::PermissionDenied);

    let bal_b_after = verify_b.query("balance", key_p1.clone(), "").unwrap();
    assert_eq!(balance(&bal_b_after), Some(0));

    drop(verify_b);
    drop(client_a);
    fleet_a.stop();
    fleet_b.stop();
}

const STABILITY_ELECTION_TIMEOUT: Duration = Duration::from_millis(250);

fn quick_250(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 250 * MS;
    c.request_timeout = 50 * MS;
}

struct DropSends {
    links: TcpLinks,
    drop: Arc<AtomicBool>,
}

impl PeerLinks for DropSends {
    fn start(&self, inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.drop.load(Ordering::SeqCst) {
            return false;
        }
        self.links.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn stop(&self) {
        self.links.stop();
    }
}

fn group_250_over(
    over: impl Fn(u16, TcpLinks) -> Arc<dyn PeerLinks>,
) -> (Vec<Option<Node>>, Vec<SocketAddr>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut addrs = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links = TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(5, me, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick_250;
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .group(cfg, over(me, links))
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .start()
            .unwrap();
        addrs.push(server.addr(Protocol::Native).unwrap());
        nodes.push(Some(Node { server, runtime }));
    }
    (nodes, addrs)
}

fn election_snapshot(nodes: &[Option<Node>], partitions: u32) -> Vec<(u64, u64, u64)> {
    let mut out = Vec::with_capacity(nodes.len() * partitions as usize);
    for slot in nodes {
        let node = slot.as_ref().expect("running node");
        for p in 0..partitions {
            out.push(
                node.runtime
                    .election_stats(p)
                    .unwrap_or_else(|| panic!("missing election_stats for partition {p}")),
            );
        }
    }
    out
}

fn wait_all_partitions_settled(nodes: &[Option<Node>], addrs: &[SocketAddr], partitions: u32) {
    let handle = nodes[0].as_ref().unwrap().runtime.handle();
    for p in 0..partitions {
        let key = (0u64..)
            .map(|i| format!("settle-p{p}-{i}"))
            .find(|k| handle.partition_of(k.as_bytes()) == p)
            .unwrap();
        let _ = primary_of(addrs, &key);
    }
    let deadline = Instant::now() + PATIENCE;
    loop {
        let snap = election_snapshot(nodes, partitions);
        let views_agree = (0..partitions as usize).all(|p| {
            let v0 = snap[p].0;
            v0 > 0 && (0..nodes.len()).all(|n| snap[n * partitions as usize + p].0 == v0)
        });
        if views_agree {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for matching views across all nodes/partitions: {snap:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn check_primary_stability(
    nodes: &[Option<Node>],
    addrs: &[SocketAddr],
    partitions: u32,
    election_timeout: Duration,
    mut inject: impl FnMut(),
) -> Result<(), String> {
    let check_delta = |phase: &str, base: &[(u64, u64, u64)]| -> Result<(), String> {
        let cur = election_snapshot(nodes, partitions);
        for n in 0..nodes.len() {
            for p in 0..partitions as usize {
                let idx = n * partitions as usize + p;
                let (bv, bvc, bpv) = base[idx];
                let (cv, cvc, cpv) = cur[idx];
                if cv != bv || cvc != bvc || cpv != bpv {
                    return Err(format!(
                        "{phase}: node {n} partition {p} drifted from (view={bv}, view_changes={bvc}, pre_votes={bpv}) \
                         to (view={cv}, view_changes={cvc}, pre_votes={cpv})"
                    ));
                }
            }
        }
        Ok(())
    };

    let base = election_snapshot(nodes, partitions);
    // Idle phase: 5 * election_timeout.
    std::thread::sleep(election_timeout * 5);
    inject();
    check_delta("idle", &base)?;

    // Light load phase: 5 * election_timeout with periodic ops across both partitions.
    let handle = nodes[0].as_ref().unwrap().runtime.handle();
    let keys: Vec<String> = (0..partitions)
        .map(|p| {
            (0u64..)
                .map(|i| format!("stable-p{p}-{i}"))
                .find(|k| handle.partition_of(k.as_bytes()) == p)
                .unwrap()
        })
        .collect();
    let mut client = GroupClient::new(addrs.to_vec());
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let until = Instant::now() + election_timeout * 5;
    let mut step = 0u64;
    while Instant::now() < until {
        let key = &keys[(step as usize) % keys.len()];
        let idem = client.new_key();
        let (reply, _) = until_taken(&mut client, |g| {
            g.command_idem("deposit", key.clone(), "1", idem)
        });
        assert!(matches!(reply, Reply::Accepted { .. }), "{reply:?}");
        step += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    check_delta("light_load", &base)
}

#[test]
fn a_healthy_three_node_group_keeps_its_primary_idle_and_under_light_load() {
    let (nodes, addrs) = group_250_over(|_, links| Arc::new(links));
    wait_all_partitions_settled(&nodes, &addrs, 2);
    check_primary_stability(&nodes, &addrs, 2, STABILITY_ELECTION_TIMEOUT, || {})
        .unwrap_or_else(|e| panic!("healthy group lost primary stability: {e}"));
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

#[test]
fn a_group_that_re_elects_every_few_election_timeouts_fails_the_primary_stability_check() {
    let drop_flag = Arc::new(AtomicBool::new(false));
    let (nodes, addrs) = group_250_over(|_, links| {
        Arc::new(DropSends {
            links,
            drop: drop_flag.clone(),
        })
    });
    wait_all_partitions_settled(&nodes, &addrs, 2);
    let err = check_primary_stability(&nodes, &addrs, 2, STABILITY_ELECTION_TIMEOUT, || {
        drop_flag.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(600));
        drop_flag.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(350));
    })
    .expect_err("periodic 600 ms heartbeat drop must fail primary stability check");
    assert!(
        err.contains("drifted"),
        "unexpected stability failure message: {err}"
    );
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}
