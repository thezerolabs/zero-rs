//! A running server changes whom it trusts, with no restart: keys and
//! revoked token ids reach the token check of every edge, and a
//! subscription ends with the credential it was made under.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_server::{ChangeError, Protocol, Server};
use zr_auth::token::TokenId;
use zr_auth::{Claims, Keys, TokenAuth, issue};
use zr_client::{Client, RefusalCode, Reply};
use zr_core::Timestamp;
use zr_gateway::{Checks, Slot};
use zr_runtime::{Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::ledger::Command;

const EDGES: usize = 2;
const HOUR: Duration = Duration::from_secs(3_600);

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap()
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

/// A server with `EDGES` edges, each with a token check of its own over
/// `keys`. Failed credentials are not counted, since every client of a
/// test comes from one address.
fn serve(runtime: &Runtime<Ledger>, keys: &Keys) -> Server {
    let keys = keys.clone();
    Server::builder(runtime)
        .configure(|config| config.edges = EDGES)
        .checks(move |_| {
            Checks::new().with(
                Slot::Authenticate,
                Box::new(TokenAuth::new(keys.clone()).failure_limit(None)),
            )
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap()
}

/// A token for alice under the current key of `keys`, with an id of
/// sixteen bytes `id`, that expires at `expires`.
fn token(keys: &Keys, id: u8, expires: Timestamp) -> String {
    issue(
        keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_id(TokenId::new([id; 16]))
            .with_issued_at(wall()),
    )
}

fn connections(server: &Server) -> Vec<u64> {
    server.edge_stats().iter().map(|e| e.connections).collect()
}

/// One client on each edge, by edge. Clients connect one at a time until
/// every edge holds one, each known by the edge whose count of connections
/// grew; the clients that are not needed are kept open with them, in
/// `spare`, so that the counts stay as they were.
fn one_on_each_edge(server: &Server, spare: &mut Vec<Client>) -> Vec<Client> {
    let addr = server.addr(Protocol::Native).unwrap();
    let mut on: Vec<Option<Client>> = (0..EDGES).map(|_| None).collect();
    for _ in 0..200 {
        if on.iter().all(Option::is_some) {
            break;
        }
        let before = connections(server);
        let mut client = Client::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // A round trip, refused for want of a credential, so that the
        // edge has taken the connection in.
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Refused(_)
        ));
        let deadline = Instant::now() + Duration::from_secs(10);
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

fn balance(client: &mut Client) -> Reply {
    client.query("balance", "alice", "").unwrap()
}

fn refused(reply: &Reply) -> &str {
    match reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unauthorized, "{refusal:?}");
            &refusal.detail
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_key_added_at_runtime_verifies_tokens_on_every_edge_with_no_restart() {
    let runtime = runtime();
    let old = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &old);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let held = connections(&server);
    let new = Keys::new(2, &[0x22; 32]).unwrap();
    let under_new = token(&new, 7, after(wall(), HOUR));
    for client in &mut clients {
        client.set_credential(under_new.clone());
        assert_eq!(refused(&balance(client)), "invalid credential");
    }

    let mut both = old.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let applied = server
        .rotate_token_keys(both)
        .expect("the token check of every edge takes the keys");
    assert_eq!(
        (applied.edges, applied.checks, applied.dead),
        (EDGES, EDGES, 0)
    );
    for (edge, client) in clients.iter_mut().enumerate() {
        let reply = balance(client);
        assert!(
            matches!(reply, Reply::Answer { .. }),
            "edge {edge}: {reply:?}"
        );
    }
    assert_eq!(
        connections(&server),
        held,
        "the same connections, on the same server"
    );
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_revoked_id_is_refused_on_every_edge() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &keys);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let expires = after(wall(), HOUR);
    for client in &mut clients {
        client.set_credential(token(&keys, 7, expires));
        assert!(matches!(balance(client), Reply::Answer { .. }));
    }

    let applied = server
        .revoke_token([7; 16], expires)
        .expect("the token check of every edge takes the revoke");
    assert_eq!((applied.edges, applied.checks), (EDGES, EDGES));
    for client in &mut clients {
        assert_eq!(refused(&balance(client)), "revoked credential");
        client.set_credential(token(&keys, 8, expires));
        assert!(
            matches!(balance(client), Reply::Answer { .. }),
            "another id passes"
        );
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_subscription_made_under_a_token_that_expires_ends_with_the_refusal_soon_after_it_expires() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &keys);
    let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    let lasts = Duration::from_secs(2);
    let expires = after(wall(), lasts);
    client.set_credential(token(&keys, 7, expires));
    client
        .set_read_timeout(Some(lasts + Duration::from_secs(5)))
        .unwrap();
    let (sub, reply) = client.subscribe("acct").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");

    let ended = client.recv();
    let at = wall();
    let ended = ended.expect("the subscription ends when its token expires");
    assert_eq!(ended.request, sub);
    assert!(refused(&ended.reply).contains("expired"), "{ended:?}");
    assert!(at >= expires, "it ended {} ns early", expires.0 - at.0);
    // The edge wakes for the expiry, so the refusal comes within one
    // round of it; the bound leaves room for a loaded machine.
    let late = Duration::from_nanos(at.0 - expires.0);
    println!("the refusal came {late:?} after the token expired");
    assert!(late < Duration::from_secs(2), "{late:?} late");
    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_subscriptions_made_under_a_revoked_id_end_on_every_edge() {
    let runtime = runtime();
    let handle = runtime.handle();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &keys);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let expires = after(wall(), HOUR);
    let mut subs = Vec::new();
    for client in &mut clients {
        client.set_credential(token(&keys, 7, expires));
        let (sub, reply) = client.subscribe("acct").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        subs.push(sub);
    }
    // One made under another id, on the first edge.
    let other = &mut clients[0];
    other.set_credential(token(&keys, 8, expires));
    let (kept, reply) = other.subscribe("other").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");

    let applied = server
        .revoke_token([7; 16], expires)
        .expect("every edge takes the revoke");
    assert_eq!(applied.edges, EDGES);
    for ((edge, client), sub) in clients.iter_mut().enumerate().zip(subs) {
        let ended = client
            .recv()
            .unwrap_or_else(|e| panic!("edge {edge}: the subscription did not end: {e}"));
        assert_eq!(ended.request, sub, "edge {edge}");
        assert!(refused(&ended.reply).contains("revoked"), "{ended:?}");
    }
    // The other id's subscription stays.
    match handle.command("other", Command::Deposit(5)).wait() {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
    let pushed = clients[0].recv().unwrap();
    assert_eq!(pushed.request, kept);
    assert!(matches!(pushed.reply, Reply::Push { .. }), "{pushed:?}");
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_change_that_no_check_takes_fails_loudly() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &keys);
    match server.change_checks("not a change any check knows") {
        Err(ChangeError::NotApplied { edge }) => assert_eq!(edge, 0),
        other => panic!("expected the change not to be applied, got {other:?}"),
    }
    server.shutdown();

    // A server with no token check takes no keys.
    let server = Server::builder(&runtime)
        .configure(|config| config.edges = EDGES)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let refused = server.rotate_token_keys(keys).unwrap_err();
    assert!(
        matches!(refused, ChangeError::NotApplied { .. }),
        "{refused:?}"
    );
    println!("{refused}");
    server.shutdown();
    runtime.shutdown();
}
