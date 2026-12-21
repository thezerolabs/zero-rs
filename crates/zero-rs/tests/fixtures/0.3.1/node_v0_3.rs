//! Minimal v0.3.1 multi-node ledger process harness for rolling-upgrade tests.
//!
//! Compiled against the archived `v0.3.1` source tree as
//! `bench/examples/group_node.rs`. Accepts the same group flags and emits the
//! same stdout listener lines as `zr-ledger` in group mode.

#![forbid(unsafe_code)]

use std::io::{self, Write as _};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_bench::{Args, ROUTING_SEED};
use zr_core::RoutingSeed;
use zr_io::{StdDir, StdOptions, SyncMode};
use zr_runtime::{
    AddressUse, DirStorage, GossipConfig, GroupConfig, LinkConfig, Member, MemberAddress,
    PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_server::{AdminToken, Protocol, Server};
use zr_testkit::Ledger;

const DEFAULT_CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;
const MS: u64 = 1_000_000;

fn parse_addr(option: &str, text: &str) -> SocketAddr {
    text.to_socket_addrs()
        .ok()
        .and_then(|mut found| found.next())
        .unwrap_or_else(|| panic!("--{option} {text}: not an address"))
}

fn parse_peers(text: &str) -> Vec<SocketAddr> {
    text.split(',')
        .map(|one| parse_addr("peers", one.trim()))
        .collect()
}

fn parse_sync(args: &Args) -> SyncMode {
    match args.get("sync") {
        None | Some("full") => SyncMode::Full,
        Some("os") => SyncMode::Os,
        Some(other) => panic!("--sync {other}: expected 'full' or 'os'"),
    }
}

fn parse_routing_seed(args: &Args) -> RoutingSeed {
    let Some(raw) = args.get("routing-seed") else {
        return ROUTING_SEED;
    };
    let trimmed = raw.trim();
    assert!(
        trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "--routing-seed must be 32 hex digits"
    );
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16)
            .unwrap_or_else(|_| panic!("--routing-seed {raw}: invalid hex"));
    }
    let seed = RoutingSeed::from_bytes(bytes);
    assert!(!seed.is_none(), "--routing-seed must not be all zeros");
    seed
}

fn quick_replica(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn fast_gossip() -> GossipConfig {
    GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    }
}

fn bind_peer_listener(addr: SocketAddr) -> TcpListener {
    if addr.port() == 0 {
        return TcpListener::bind(addr)
            .unwrap_or_else(|e| panic!("failed to bind peer listener at {addr}: {e}"));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match TcpListener::bind(addr) {
            Ok(listener) => return listener,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("failed to bind peer listener at {addr}: {e}"),
        }
    }
}

fn read_admin_token(args: &Args) -> Option<AdminToken> {
    match (args.get("admin-token-file"), args.get("admin-token")) {
        (Some(_), Some(_)) => panic!("pass at most one of --admin-token-file and --admin-token"),
        (Some(path), None) => {
            let raw = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("--admin-token-file {path}: {e}"));
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            Some(
                AdminToken::new(trimmed)
                    .unwrap_or_else(|e| panic!("--admin-token-file {path}: {e}")),
            )
        }
        (None, Some(tok)) => {
            Some(AdminToken::new(tok).unwrap_or_else(|e| panic!("--admin-token: {e}")))
        }
        (None, None) => None,
    }
}

fn main() {
    let args = Args::parse();
    assert!(
        args.get("node-id").is_none() || args.get("id").is_none(),
        "pass at most one of --node-id and --id"
    );
    let me: u16 = if args.get("node-id").is_some() {
        args.num("node-id", 0)
    } else if args.get("id").is_some() {
        args.num("id", 0)
    } else {
        panic!("--node-id (or --id) is required");
    };
    let cluster_id: u64 = args.num("cluster-id", DEFAULT_CLUSTER_ID);
    assert!(cluster_id != 0, "--cluster-id must be non-zero");
    let routing_seed = parse_routing_seed(&args);
    let quick = args.switch("quick", false);
    let gossip = if quick {
        fast_gossip()
    } else {
        GossipConfig::default()
    };

    assert!(
        args.get("peers").is_none() || args.get("peer").is_none(),
        "pass at most one of --peers and --peer"
    );
    let link_cfg = LinkConfig {
        cluster_id,
        ..LinkConfig::default()
    };
    let (mut cfg, links, peer_addr): (GroupConfig, Arc<dyn PeerLinks>, SocketAddr) =
        if let Some(text) = args.get("peers") {
            let mut peers = parse_peers(text);
            assert!(
                me != u16::MAX && usize::from(me) < peers.len(),
                "--node-id {me}: --peers lists {} nodes",
                peers.len()
            );
            let listener = bind_peer_listener(peers[usize::from(me)]);
            let bound = listener.local_addr().expect("peer local addr");
            peers[usize::from(me)] = bound;
            let tcp = Arc::new(
                TcpLinks::new(me, listener, peers.clone(), link_cfg)
                    .unwrap_or_else(|e| panic!("node {me}: TcpLinks::new failed: {e}")),
            );
            let admins = args.get("admins").map(parse_peers);
            if let Some(ref a) = admins {
                assert_eq!(a.len(), peers.len(), "--admins count must match --peers");
            }
            let clients = args.get("clients").map(parse_peers);
            if let Some(ref c) = clients {
                assert_eq!(c.len(), peers.len(), "--clients count must match --peers");
            }
            let formation = peers
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut addresses = vec![MemberAddress {
                        use_kind: AddressUse::Peer,
                        address: p.to_string(),
                    }];
                    if let Some(ref c) = clients {
                        addresses.push(MemberAddress {
                            use_kind: AddressUse::Client,
                            address: c[i].to_string(),
                        });
                    }
                    if let Some(ref a) = admins {
                        addresses.push(MemberAddress {
                            use_kind: AddressUse::Admin,
                            address: a[i].to_string(),
                        });
                    }
                    Member {
                        node: i as u16,
                        stint: 0,
                        addresses,
                    }
                })
                .collect();
            let mut group = GroupConfig::new(cluster_id, me, peers.len() as u16, routing_seed)
                .with_formation_members(formation)
                .with_peer_address(bound.to_string())
                .with_gossip_config(gossip);
            group.new_group = args.switch("new-group", true);
            (group, tcp, bound)
        } else if let Some(text) = args.get("peer") {
            let listener = bind_peer_listener(parse_addr("peer", text));
            let bound = listener.local_addr().expect("peer local addr");
            let tcp = Arc::new(
                TcpLinks::listen(me, listener, link_cfg)
                    .unwrap_or_else(|e| panic!("node {me}: TcpLinks::listen failed: {e}")),
            );
            let group = GroupConfig::node(cluster_id, me, routing_seed)
                .with_peer_address(bound.to_string())
                .with_gossip_config(gossip);
            (group, tcp, bound)
        } else {
            panic!("one of --peers or --peer is required");
        };
    if quick {
        cfg.tune = quick_replica;
    }

    let mut builder = Runtime::builder(Ledger).partitions(args.num("partitions", 4));
    builder = match args.get("dir") {
        Some(dir) => {
            let std_dir = StdDir::open(
                dir,
                StdOptions {
                    sync: parse_sync(&args),
                    ..StdOptions::default()
                },
            )
            .unwrap_or_else(|e| panic!("--dir {dir}: {e}"));
            builder.storage(DirStorage::new(std_dir))
        }
        None => builder.memory(),
    };
    let runtime = builder
        .group(cfg, links)
        .start()
        .expect("the v0.3.1 runtime did not start");

    let mut listeners = Vec::new();
    for (option, protocol) in [("http", Protocol::Http), ("native", Protocol::Native)] {
        if let Some(text) = args.get(option) {
            listeners.push((protocol, parse_addr(option, text)));
        }
    }
    let edges: usize = args.num("edges", 2);
    let max_connections = args
        .get("max-connections")
        .map(|_| args.num::<usize>("max-connections", 0));
    let mut server_builder = Server::builder(&runtime).configure(|c| {
        c.edges = edges;
        if let Some(max) = max_connections {
            c.max_connections = max;
        }
    });
    for (protocol, at) in &listeners {
        server_builder = server_builder.listen(*protocol, *at);
    }
    if let Some(native_idx) = listeners.iter().position(|(p, _)| *p == Protocol::Native) {
        server_builder = server_builder.tell_routing(native_idx);
    }
    let admin_token = read_admin_token(&args);
    if let Some(text) = args.get("admin") {
        server_builder = server_builder.listen_with_admin(Protocol::Http, parse_addr("admin", text));
        if let Some(token) = admin_token {
            server_builder = server_builder.admin_token(token);
        }
    } else if admin_token.is_some() {
        panic!("--admin-token / --admin-token-file requires --admin");
    }

    let server = server_builder
        .start()
        .expect("the v0.3.1 server did not start");
    let native_addr = server.addr(Protocol::Native);
    let admin_addr = server
        .config()
        .admin_listeners
        .first()
        .and_then(|&idx| server.addrs().get(idx))
        .map(|(_, at)| *at);
    if let Some(admin) = runtime.admin() {
        admin.set_listener_addresses(
            native_addr.map(|a| a.to_string()),
            admin_addr.map(|a| a.to_string()),
        );
    }

    println!("Peer on {peer_addr}");
    let admins = &server.config().admin_listeners;
    for (i, (protocol, at)) in server.addrs().iter().enumerate() {
        if admins.contains(&i) {
            println!("{protocol:?} on {at}, with /admin");
        } else {
            println!("{protocol:?} on {at}");
        }
    }
    let _ = io::stdout().flush();

    match args.get("seconds") {
        Some(_) => std::thread::sleep(Duration::from_secs_f64(args.num("seconds", 0.0))),
        None => loop {
            std::thread::park();
        },
    }
    server.shutdown();
    runtime.shutdown();
}
