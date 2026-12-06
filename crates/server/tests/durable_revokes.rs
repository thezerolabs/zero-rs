//! Durable token revocations, retired keys and the freshness gate across
//! restarts, server reloads and a three-node replication group.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use zero_rs_server::{ChangeError, PRIMARY_WAIT, Protocol, Server, ServerError, on_primary};
use zr_auth::token::TokenId;
use zr_auth::{Claims, Keys, MAX_REVOKED, TokenAuth, issue};
use zr_client::{Client, Message, RefusalCode, Reply};
use zr_core::Timestamp;
use zr_gateway::{ChangeRefusal, Checks, Slot};
use zr_runtime::{
    GroupConfig, Inbound, LinkConfig, PeerLinks, ReplicaConfig, Runtime, SystemEvent, TcpLinks,
};
use zr_testkit::Ledger;
use zr_wire::{ClientCodec, ClientConfig, ClientEvent};

const EDGES: usize = 2;
const HOUR: Duration = Duration::from_secs(3_600);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_secs(60);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-durable-revokes-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn wall() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Timestamp(u64::try_from(since.as_nanos()).unwrap())
}

fn after(at: Timestamp, lasts: Duration) -> Timestamp {
    Timestamp(at.0 + u64::try_from(lasts.as_nanos()).unwrap())
}

fn before(at: Timestamp, lasts: Duration) -> Timestamp {
    Timestamp(at.0 - u64::try_from(lasts.as_nanos()).unwrap())
}

fn token(keys: &Keys, id: u8, expires: Timestamp) -> String {
    issue(
        keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_id(TokenId::new([id; 16]))
            .with_issued_at(wall()),
    )
}

fn serve_with(runtime: &Runtime<Ledger>, auth: TokenAuth) -> Server {
    let auth = auth.failure_limit(None);
    Server::builder(runtime)
        .configure(|config| config.edges = EDGES)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Native, local())
        .start()
        .unwrap()
}

fn connect(addr: SocketAddr, cred: Option<&str>) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    if let Some(cred) = cred {
        client.set_credential(cred.to_owned());
    }
    client
}

fn balance(client: &mut Client) -> Reply {
    client.query("balance", "alice", "").unwrap()
}

fn connections(server: &Server) -> Vec<u64> {
    server.edge_stats().iter().map(|e| e.connections).collect()
}

fn one_on_each_edge(server: &Server, spare: &mut Vec<Client>) -> Vec<Client> {
    let addr = server.addr(Protocol::Native).unwrap();
    let mut on: Vec<Option<Client>> = (0..EDGES).map(|_| None).collect();
    for _ in 0..200 {
        if on.iter().all(Option::is_some) {
            break;
        }
        let before = connections(server);
        let mut client = connect(addr, None);
        assert!(matches!(balance(&mut client), Reply::Refused(_)));
        let deadline = Instant::now() + PATIENCE;
        let edge = loop {
            let now = connections(server);
            if let Some(edge) = (0..EDGES).find(|&e| now[e] > before[e]) {
                break edge;
            }
            assert!(Instant::now() < deadline, "no edge counted the connection");
            std::thread::sleep(Duration::from_millis(1));
        };
        match &mut on[edge] {
            slot @ None => *slot = Some(client),
            Some(_) => spare.push(client),
        }
    }
    on.into_iter()
        .map(|client| client.expect("a connection on every edge"))
        .collect()
}

fn assert_unauthorized(reply: &Reply, detail: &str) {
    match reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unauthorized, "{refusal:?}");
            assert_eq!(refusal.detail, detail, "{refusal:?}");
        }
        other => panic!("expected Unauthorized({detail:?}), got {other:?}"),
    }
}

fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn nth_id(n: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

/// Links that drop every message to or from the replica named in `cut`
/// (`usize::MAX` means every link is open).
struct CutLinks {
    me: usize,
    links: TcpLinks,
    cut: Arc<AtomicUsize>,
}

impl PeerLinks for CutLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let cut = self.cut.load(Ordering::SeqCst);
        if self.me == cut || usize::from(to) == cut {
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

fn start_group(
    auth: &TokenAuth,
    fresh_within: Duration,
    configure: impl Fn(&mut zr_runtime::RuntimeConfig),
) -> (Vec<Option<Node>>, Vec<SocketAddr>, Arc<AtomicUsize>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let cut = Arc::new(AtomicUsize::new(usize::MAX));
    let mut runtimes = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let links =
            TcpLinks::new(me as u16, listener, peers.clone(), LinkConfig::default()).unwrap();
        let wrapped = Arc::new(CutLinks {
            me,
            links,
            cut: cut.clone(),
        });
        let mut cfg = GroupConfig::new(19, me as u16, 3, zr_core::RoutingSeed::NONE);
        cfg.new_group = true;
        cfg.tune = quick;
        cfg.fresh_within = Some(fresh_within);
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .configure(&configure)
            .group(cfg, wrapped)
            .start()
            .unwrap();
        runtimes.push(runtime);
    }
    let mut nodes = Vec::new();
    let mut addrs = Vec::new();
    for runtime in runtimes {
        let check = auth.clone().failure_limit(None);
        let server = Server::builder(&runtime)
            .configure(|c| c.edges = EDGES)
            .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(check.clone())))
            .listen(Protocol::Native, local())
            .start()
            .unwrap();
        addrs.push(server.addr(Protocol::Native).unwrap());
        nodes.push(Some(Node { server, runtime }));
    }
    (nodes, addrs, cut)
}

/// Sends `message` without declaring support for newer refusal codes, as a
/// 0.2 client does.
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

/// Finds a key owned by partition 0.
fn key_on_part0(runtime: &Runtime<Ledger>) -> String {
    let handle = runtime.handle();
    (0..)
        .map(|i| format!("p0-{i}"))
        .find(|key| handle.partition_of(key.as_bytes()) == 0)
        .unwrap()
}

/// Returns whether a query with `cred` on `addr` passed token verification
/// (either answered or refused `NotLeader`).
fn passed_auth(addr: SocketAddr, key: &str, cred: &str) -> bool {
    let Ok(mut client) = Client::connect(addr) else {
        return false;
    };
    let _ = client.set_read_timeout(Some(PATIENCE));
    client.set_credential(cred.to_owned());
    match client.query("balance", key.to_owned(), "") {
        Ok(Reply::Answer { .. }) => true,
        Ok(Reply::Refused(r)) => r.code == RefusalCode::NotLeader,
        _ => false,
    }
}

#[test]
fn revokes_and_unrevokes_survive_server_reload_and_runtime_restart() {
    let dir = TempDir::new("reload-restart");
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let expires = after(wall(), HOUR);
    let tok_a = token(&keys, 1, expires);
    let tok_b = token(&keys, 2, expires);

    let runtime = Runtime::builder(Ledger)
        .dir(&dir.0)
        .partitions(2)
        .start()
        .unwrap();
    let server = serve_with(&runtime, TokenAuth::new(keys.clone()));
    server.revoke_token([1; 16], expires).unwrap();
    server.revoke_token([2; 16], expires).unwrap();
    server.unrevoke_token([2; 16]).unwrap();

    // Reload a fresh server on the same runtime after shutdown hands back the feed.
    server.shutdown();
    let reloaded = serve_with(&runtime, TokenAuth::new(keys.clone()));
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&reloaded, &mut spare);
    for client in &mut clients {
        client.set_credential(tok_a.clone());
        assert_unauthorized(&balance(client), "revoked credential");
        client.set_credential(tok_b.clone());
        assert!(matches!(balance(client), Reply::Answer { .. }));
    }
    drop((clients, spare));
    reloaded.shutdown();
    runtime.shutdown();

    // Reopen the runtime from disk with completely empty in-memory checks.
    let reopened = Runtime::builder(Ledger)
        .dir(&dir.0)
        .partitions(2)
        .start()
        .unwrap();
    let server = serve_with(&reopened, TokenAuth::new(keys.clone()));
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    for client in &mut clients {
        client.set_credential(tok_a.clone());
        assert_unauthorized(&balance(client), "revoked credential");
        client.set_credential(tok_b.clone());
        assert!(matches!(balance(client), Reply::Answer { .. }));
    }
    drop((clients, spare));
    server.shutdown();
    reopened.shutdown();
}

#[test]
fn only_one_server_with_token_checks_may_hold_a_runtimes_feed() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let first = serve_with(&runtime, TokenAuth::new(keys.clone()));

    let auth = TokenAuth::new(keys.clone());
    let second = Server::builder(&runtime)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Native, local())
        .start();
    match second {
        Err(ServerError::Config(why)) => assert!(why.contains("feed"), "{why}"),
        Err(other) => panic!("expected ServerError::Config, got {other:?}"),
        Ok(_) => panic!("second gated server started while the first held the feed"),
    }

    // A server with no token checks does not take the feed and starts normally.
    let plain = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    plain.shutdown();

    let expires = after(wall(), HOUR);
    first.revoke_token([9; 16], expires).unwrap();
    first.shutdown();

    // Once the first server stops, a new gated server takes the feed and sees prior revokes.
    let replacement = serve_with(&runtime, TokenAuth::new(keys.clone()));
    let mut client = connect(
        replacement.addr(Protocol::Native).unwrap(),
        Some(&token(&keys, 9, expires)),
    );
    assert_unauthorized(&balance(&mut client), "revoked credential");
    drop(client);
    replacement.shutdown();
    runtime.shutdown();
}

#[test]
fn retired_keys_survive_restart_even_when_started_with_old_keys() {
    let dir = TempDir::new("retired-keys");
    let one = Keys::new(1, &[0x11; 32]).unwrap();
    let two = Keys::new(2, &[0x22; 32]).unwrap();
    let mut both = one.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let expires = after(wall(), HOUR);
    let tok1 = token(&one, 1, expires);
    let tok2 = token(&two, 2, expires);

    let runtime = Runtime::builder(Ledger)
        .dir(&dir.0)
        .partitions(1)
        .start()
        .unwrap();
    let server = serve_with(&runtime, TokenAuth::new(both.clone()));
    server.rotate_token_keys(two.clone()).unwrap();
    assert_eq!(
        server.rotate_token_keys(both.clone()),
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Retired { key: 1 },
        })
    );
    server.shutdown();
    runtime.shutdown();

    // Restart with the old key ring containing retired key 1 (and as current key).
    let reopened = Runtime::builder(Ledger)
        .dir(&dir.0)
        .partitions(1)
        .start()
        .unwrap();
    let server = serve_with(&reopened, TokenAuth::new(both.clone()));
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    for client in &mut clients {
        client.set_credential(tok1.clone());
        assert_unauthorized(&balance(client), "invalid credential");
        client.set_credential(tok2.clone());
        assert!(matches!(balance(client), Reply::Answer { .. }));
    }

    // Retiring key 2 directly ends subscriptions made under it and is idempotent.
    clients[0].set_credential(tok2.clone());
    let (sub, reply) = clients[0].subscribe("acct").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    server.retire_token_keys(&[2]).unwrap();
    let ended = clients[0].recv().unwrap();
    assert_eq!(ended.request, sub);
    assert!(
        matches!(
            ended.reply,
            Reply::Refused(ref r)
                if r.code == RefusalCode::Unauthorized && r.detail.contains("no longer accepted")
        ),
        "{ended:?}"
    );
    // Already retired: calling again succeeds without error.
    let again = server.retire_token_keys(&[1, 2]).unwrap();
    assert_eq!((again.edges, again.checks), (EDGES, 0));
    drop((clients, spare));
    server.shutdown();
    reopened.shutdown();
}

#[test]
fn passed_and_full_revokes_end_open_subscriptions_without_writing_to_the_log() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let leeway = Duration::from_secs(60);
    let expires = after(wall(), HOUR);
    let tok = token(&keys, 7, expires);

    let server = serve_with(
        &runtime,
        TokenAuth::new(keys.clone()).leeway(leeway).unwrap(),
    );
    let mut client = connect(server.addr(Protocol::Native).unwrap(), Some(&tok));
    let (sub, reply) = client.subscribe("acct").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");

    assert_eq!(
        server.revoke_token([7; 16], before(wall(), leeway)),
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Passed,
        })
    );
    let ended = client.recv().unwrap();
    assert_eq!(ended.request, sub);
    assert!(matches!(ended.reply, Reply::Refused(ref r) if r.detail.contains("revoked")));
    assert!(matches!(balance(&mut client), Reply::Answer { .. }));
    drop(client);
    server.shutdown();

    // Partition 0's system table is still empty.
    let mut feed = runtime.system().feed().unwrap();
    let (_, events) = feed.next(PATIENCE);
    assert!(matches!(
        events.as_slice(),
        [SystemEvent::Set { entries, .. }] if entries.is_empty()
    ));
    drop(feed);

    // Fill the table to MAX_REVOKED and confirm Full also ends open subscriptions.
    let system = runtime.system();
    let mut n = 0u64;
    while (n as usize) < MAX_REVOKED {
        let end = (n + 128).min(MAX_REVOKED as u64);
        let entries = (n..end)
            .map(|i| (nth_id(i).to_vec(), Timestamp(u64::MAX)))
            .collect();
        system.write(1, entries, PATIENCE).unwrap();
        n = end;
    }
    let server = serve_with(&runtime, TokenAuth::new(keys.clone()));
    let mut client = connect(server.addr(Protocol::Native).unwrap(), Some(&tok));
    let (sub, reply) = client.subscribe("acct").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    assert_eq!(
        server.revoke_token([7; 16], expires),
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Full,
        })
    );
    let ended = client.recv().unwrap();
    assert_eq!(ended.request, sub);
    assert!(matches!(ended.reply, Reply::Refused(ref r) if r.detail.contains("revoked")));
    assert!(matches!(balance(&mut client), Reply::Answer { .. }));
    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn clock_skew_extends_the_hold_end_written_to_partition_zero() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let cap = Duration::from_secs(1);
    let skew = Duration::from_secs(60);
    let auth = TokenAuth::new(keys).max_lifetime(Some(cap));
    let server = Server::builder(&runtime)
        .configure(|c| c.clock_skew = skew)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let before_revoke = wall();
    server
        .revoke_token([0x5a; 16], after(before_revoke, cap))
        .unwrap();
    server.shutdown();

    let mut feed = runtime.system().feed().unwrap();
    let (_, events) = feed.next(PATIENCE);
    let entries = events
        .into_iter()
        .find_map(|e| match e {
            SystemEvent::Set { entries, .. } => Some(entries),
            _ => None,
        })
        .expect("expected initial Set");
    assert_eq!(entries.len(), 1);
    let (kind, key, end) = &entries[0];
    assert_eq!((*kind, key.as_slice()), (1, &[0x5a; 16][..]));
    let expected_min = after(before_revoke, cap + skew);
    assert!(
        *end >= expected_min,
        "end {end:?} did not include cap + clock_skew ({expected_min:?})"
    );
    drop(feed);
    runtime.shutdown();
}

#[test]
fn group_revokes_follow_primary_retire_keys_and_survive_failover() {
    let one = Keys::new(1, &[0x11; 32]).unwrap();
    let two = Keys::new(2, &[0x22; 32]).unwrap();
    let mut both = one.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let expires = after(wall(), HOUR);
    // Signed under key 2 so retiring key 1 still leaves id [1; 16] refused as revoked.
    let tok_a = token(&two, 1, expires);
    let tok_b = token(&two, 2, expires);

    let (mut nodes, addrs, _cut) = start_group(
        &TokenAuth::new(both.clone()),
        Duration::from_secs(5),
        |_| {},
    );
    let p0_key = key_on_part0(&nodes[0].as_ref().unwrap().runtime);
    wait_until("all nodes fresh", SETTLE, || {
        addrs.iter().all(|&addr| passed_auth(addr, &p0_key, &tok_a))
    });

    // Find partition 0's primary via an idempotent unrevoke through on_primary.
    let (primary, _) = on_primary(3, 0, PRIMARY_WAIT, |n| {
        nodes[usize::from(n)]
            .as_ref()
            .unwrap()
            .server
            .unrevoke_token([0xff; 16])
    })
    .unwrap();
    let backup1 = usize::from((primary + 1) % 3);
    let backup2 = usize::from((primary + 2) % 3);

    // Revoking directly on a backup fails with NotWritten(NotLeader) and empty keys.
    match nodes[backup1]
        .as_ref()
        .unwrap()
        .server
        .revoke_token([1; 16], expires)
    {
        Err(ChangeError::NotWritten { refusal, keys }) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
            assert!(keys.is_empty(), "{keys:?}");
        }
        other => panic!("expected NotWritten(NotLeader), got {other:?}"),
    }

    // on_primary starting at the backup forwards to the primary and propagates everywhere.
    let (wrote, _) = on_primary(3, backup1 as u16, PRIMARY_WAIT, |n| {
        nodes[usize::from(n)]
            .as_ref()
            .unwrap()
            .server
            .revoke_token([1; 16], expires)
    })
    .unwrap();
    assert_eq!(wrote, primary);
    for (at, &addr) in addrs.iter().enumerate() {
        wait_until(
            &format!("node {at} refuses revoked token"),
            PATIENCE,
            || {
                let mut client = connect(addr, Some(&tok_a));
                matches!(
                    client.query("balance", p0_key.clone(), ""),
                    Ok(Reply::Refused(ref r))
                        if r.code == RefusalCode::Unauthorized && r.detail == "revoked credential"
                )
            },
        );
    }

    // Rotating away key 1 on backup1 before the primary retires it returns NotWritten with [1].
    let unwritten = match nodes[backup1]
        .as_ref()
        .unwrap()
        .server
        .rotate_token_keys(two.clone())
    {
        Err(ChangeError::NotWritten { refusal, keys }) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
            assert_eq!(keys, vec![1]);
            keys
        }
        other => panic!("expected NotWritten with key [1], got {other:?}"),
    };
    on_primary(3, backup1 as u16, PRIMARY_WAIT, |n| {
        nodes[usize::from(n)]
            .as_ref()
            .unwrap()
            .server
            .retire_token_keys(&unwritten)
    })
    .unwrap();

    // Every node now refuses tokens signed by key 1 (even backup2, which still holds `both`).
    let tok_other_under_one = token(&one, 3, expires);
    for (at, &addr) in addrs.iter().enumerate() {
        wait_until(
            &format!("node {at} refuses retired key 1"),
            PATIENCE,
            || {
                let mut client = connect(addr, Some(&tok_other_under_one));
                matches!(
                    client.query("balance", p0_key.clone(), ""),
                    Ok(Reply::Refused(ref r))
                        if r.code == RefusalCode::Unauthorized && r.detail == "invalid credential"
                )
            },
        );
    }
    // Rotating backup2 now sees key 1 is already retired through its feed and succeeds locally.
    nodes[backup2]
        .as_ref()
        .unwrap()
        .server
        .rotate_token_keys(two.clone())
        .unwrap();

    // Failover: stop partition 0's primary and verify the new primary still refuses both.
    nodes[usize::from(primary)].take().unwrap().stop();
    let (next_primary, _) = on_primary(3, backup1 as u16, SETTLE, |n| {
        match nodes[usize::from(n)].as_ref() {
            Some(node) => node.server.unrevoke_token([0xfe; 16]),
            None => Err(ChangeError::NotWritten {
                refusal: zr_core::Refusal::new(RefusalCode::Stopped, "stopped in test"),
                keys: Vec::new(),
            }),
        }
    })
    .unwrap();
    assert_ne!(next_primary, primary);
    let next_addr = addrs[usize::from(next_primary)];
    let mut client = connect(next_addr, Some(&tok_a));
    wait_until(
        "new primary fresh and refuses revoked token",
        PATIENCE,
        || match client.query("balance", p0_key.clone(), "").unwrap() {
            Reply::Refused(r) if r.code == RefusalCode::Unavailable => false,
            reply => {
                assert_unauthorized(&reply, "revoked credential");
                true
            }
        },
    );
    client.set_credential(tok_other_under_one);
    assert_unauthorized(
        &client.query("balance", p0_key.clone(), "").unwrap(),
        "invalid credential",
    );
    client.set_credential(tok_b);
    assert!(matches!(
        client.query("balance", p0_key, "").unwrap(),
        Reply::Answer { .. }
    ));
    drop(client);
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

#[test]
fn cut_off_replica_refuses_tokens_with_unavailable_and_recovers_when_reconnected() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let expires = after(wall(), HOUR);
    let tok = token(&keys, 4, expires);
    let auth = TokenAuth::new(keys).allow_anonymous(true);
    let fresh_within = Duration::from_millis(600);

    let (nodes, addrs, cut) = start_group(&auth, fresh_within, |_| {});
    let p0_key = key_on_part0(&nodes[0].as_ref().unwrap().runtime);
    wait_until("all nodes fresh", SETTLE, || {
        addrs.iter().all(|&addr| passed_auth(addr, &p0_key, &tok))
    });

    // Cut off node 2 completely from the rest of the group.
    let isolated = 2;
    cut.store(isolated, Ordering::SeqCst);
    wait_until("isolated node gates tokens", PATIENCE, || {
        let mut client = connect(addrs[isolated], Some(&tok));
        matches!(
            client.query("balance", p0_key.clone(), ""),
            Ok(Reply::Refused(ref r)) if r.code == RefusalCode::Unavailable
        )
    });

    // Wait across several feed loop wakeups to confirm an expired bound stays closed.
    std::thread::sleep(Duration::from_millis(200));
    let mut client = connect(addrs[isolated], Some(&tok));
    match client.query("balance", p0_key.clone(), "").unwrap() {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unavailable);
            assert_eq!(refusal.code as u8, 17);
            assert!(refusal.retry_after_ms > 0, "{refusal:?}");
        }
        other => panic!("expected Unavailable(17), got {other:?}"),
    }

    // A client from before code 17 receives Overloaded with the same retry hint.
    let older = as_older_client(
        addrs[isolated],
        Message::query(0, "balance", p0_key.clone(), "").with_credential(tok.clone()),
    );
    match older {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Overloaded);
            assert!(refusal.retry_after_ms > 0, "{refusal:?}");
        }
        other => panic!("expected Overloaded for older client, got {other:?}"),
    }

    // Anonymous requests are not blocked by the token freshness gate.
    let mut anon = connect(addrs[isolated], None);
    match anon.query("balance", p0_key.clone(), "").unwrap() {
        Reply::Answer { .. } => {}
        Reply::Refused(refusal) => assert_ne!(refusal.code, RefusalCode::Unavailable),
        other => panic!("unexpected anonymous reply: {other:?}"),
    }
    drop((client, anon));

    // Heal the network and confirm the isolated node serves tokens again.
    cut.store(usize::MAX, Ordering::SeqCst);
    wait_until("reconnected node is fresh again", SETTLE, || {
        passed_auth(addrs[isolated], &p0_key, &tok)
    });
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}

#[test]
fn group_without_standby_starts_and_refuses_tokens_with_unavailable() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let tok = token(&keys, 5, after(wall(), HOUR));
    let (nodes, addrs, _cut) = start_group(&TokenAuth::new(keys), Duration::from_secs(5), |c| {
        c.snapshot_every = 0
    });
    let mut client = connect(addrs[0], Some(&tok));
    match balance(&mut client) {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unavailable);
            assert_eq!(refusal.code as u8, 17);
            assert!(refusal.retry_after_ms > 0, "{refusal:?}");
        }
        other => panic!("expected Unavailable(17) with no standby, got {other:?}"),
    }
    drop(client);
    for node in nodes.into_iter().flatten() {
        node.stop();
    }
}
