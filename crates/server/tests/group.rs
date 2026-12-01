//! Three servers whose runtimes are the replicas of one group, on the
//! loopback interface, and the clients that talk to them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, GroupClient, Message, RefusalCode, Reply};
use zr_runtime::{GroupConfig, LinkConfig, ReplicaConfig, Runtime, TcpLinks};
use zr_testkit::Ledger;
use zr_wire::{ClientCodec, ClientConfig, ClientEvent};

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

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
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut addrs = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links = TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(5, me, 3);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .group(cfg, Arc::new(links))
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
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "no node answered for {key}");
        for (at, addr) in addrs.iter().enumerate() {
            let Ok(mut client) = Client::connect(addr) else {
                continue;
            };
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

#[test]
fn a_backup_names_the_primary_to_a_client_that_reads_it_and_tells_an_older_one_it_stopped() {
    let (nodes, addrs) = group();
    let primary = primary_of(&addrs, "alice");
    let backup = (primary + 1) % 3;

    let mut client = Client::connect(addrs[backup]).unwrap();
    match client.command("deposit", "alice", "1").unwrap() {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader);
            assert_eq!(refusal.leader.map(usize::from), Some(primary));
        }
        other => panic!("a backup took a command: {other:?}"),
    }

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
    // The primary answers either kind of client.
    let reply = as_older_client(addrs[primary], Message::query(0, "balance", "alice", ""));
    assert_eq!(balance(&reply), Some(0));
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

#[test]
fn a_group_client_follows_the_hint_in_one_hop_and_finds_the_next_primary() {
    let (mut nodes, addrs) = group();
    let primary = primary_of(&addrs, "bob");
    let mut group = GroupClient::new(addrs.clone());
    group.set_read_timeout(Some(PATIENCE)).unwrap();
    group.set_node((primary + 1) % 3);
    let mut sum = 0;
    for i in 1..=10u64 {
        sum += i;
        let reply = group.command("deposit", "bob", i.to_string()).unwrap();
        assert_eq!(balance(&reply), Some(sum), "{reply:?}");
    }
    assert_eq!(group.hops(), 1, "one hop, then straight to the primary");
    assert_eq!(group.node(), primary);

    // The primary goes. A deposit sent again with its key until it is
    // taken is carried out once.
    nodes[primary].take().unwrap().stop();
    let key = group.new_key();
    let deadline = Instant::now() + PATIENCE;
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
    let again = group.command_idem("deposit", "bob", "100", key).unwrap();
    assert_eq!(balance(&again), Some(sum + 100), "decided once");
    let answer = group.query("balance", "bob", "").unwrap();
    assert_eq!(balance(&answer), Some(sum + 100));
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}
