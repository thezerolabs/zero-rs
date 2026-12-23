//! A running server changes whom it trusts, with no restart: keys and
//! revoked token ids reach the token check of every edge, and a
//! subscription ends with the credential it was made under.

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_server::{ChangeError, Protocol, Server};
use zr_auth::token::TokenId;
use zr_auth::{Claims, Keys, MAX_REVOKED, TokenAuth, issue};
use zr_client::{Client, RefusalCode, Reply};
use zr_core::Timestamp;
use zr_gateway::{ChangeRefusal, Checks, Slot};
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

fn before(at: Timestamp, lasts: Duration) -> Timestamp {
    Timestamp(at.0 - u64::try_from(lasts.as_nanos()).unwrap())
}

fn sleep_until(at: Timestamp) {
    loop {
        let now = wall();
        if now >= at {
            break;
        }
        std::thread::sleep(Duration::from_nanos(at.0 - now.0));
    }
}

/// A server with `EDGES` edges, each with a token check of its own over
/// `keys`. Failed credentials are not counted, since every client of a
/// test comes from one address.
fn serve(runtime: &Runtime<Ledger>, keys: &Keys) -> Server {
    serve_with(runtime, TokenAuth::new(keys.clone()))
}

/// A server with `EDGES` edges, each with a copy of `auth` as its token
/// check, which counts no failed credentials.
fn serve_with(runtime: &Runtime<Ledger>, auth: TokenAuth) -> Server {
    let auth = auth.failure_limit(None);
    Server::builder(runtime)
        .configure(|config| config.edges = EDGES)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Native, local())
        .start()
        .unwrap()
}

/// A token for alice under the current key of `keys`, with an id of
/// sixteen bytes `id`, that expires at `expires`.
fn token(keys: &Keys, id: u8, expires: Timestamp) -> String {
    token_at(keys, id, wall(), expires)
}

/// As [`token`], for a token that says it was issued at `issued`.
fn token_at(keys: &Keys, id: u8, issued: Timestamp, expires: Timestamp) -> String {
    issue(
        keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_id(TokenId::new([id; 16]))
            .with_issued_at(issued),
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

/// As [`refused`], for a reply from edge `edge`.
fn refused_on(edge: usize, reply: &Reply) -> &str {
    match reply {
        Reply::Refused(refusal) => {
            assert_eq!(
                refusal.code,
                RefusalCode::Unauthorized,
                "edge {edge}: {refusal:?}"
            );
            &refusal.detail
        }
        other => panic!("edge {edge}: expected a refusal, got {other:?}"),
    }
}

fn answered_on(edge: usize, reply: &Reply) {
    assert!(
        matches!(reply, Reply::Answer { .. }),
        "edge {edge}: {reply:?}"
    );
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
        .set_read_timeout(Some(lasts + Duration::from_secs(10)))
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
    assert!(late < Duration::from_secs(10), "{late:?} late");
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

#[test]
fn a_revoked_id_is_refused_on_every_edge_after_the_time_given_until_it_is_unrevoked() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    // No cap on lifetimes, as by default.
    let server = serve(&runtime, &keys);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let token = token(&keys, 7, after(wall(), HOUR));
    for (edge, client) in clients.iter_mut().enumerate() {
        client.set_credential(token.clone());
        answered_on(edge, &balance(client));
    }

    // The time given is far earlier than the token's expiry.
    let until = after(wall(), Duration::from_secs(1));
    server
        .revoke_token([7; 16], until)
        .expect("every edge takes the revoke");
    // The first edge sees the token; the others do not.
    assert_eq!(
        refused_on(0, &balance(&mut clients[0])),
        "revoked credential"
    );
    // Once the time given has passed, another revoke has every edge forget
    // the ids that have run out. Without a cap none has: the token is
    // refused on every edge, however it reconnects.
    sleep_until(after(until, Duration::from_secs(1)));
    server
        .revoke_token([8; 16], after(wall(), HOUR))
        .expect("every edge takes the revoke");
    for (edge, client) in clients.iter_mut().enumerate() {
        assert_eq!(refused_on(edge, &balance(client)), "revoked credential");
    }

    // Unrevoked, it passes on every edge again.
    let applied = server
        .unrevoke_token([7; 16])
        .expect("every edge takes the unrevoke");
    assert_eq!((applied.edges, applied.checks), (EDGES, EDGES));
    for (edge, client) in clients.iter_mut().enumerate() {
        answered_on(edge, &balance(client));
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn with_a_cap_a_revoked_id_is_refused_on_every_edge_while_a_token_valid_at_the_revoke_can_pass() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let cap = Duration::from_secs(1);
    let leeway = Duration::from_secs(4);
    let auth = TokenAuth::new(keys.clone())
        .max_lifetime(Some(cap))
        .leeway(leeway)
        .unwrap();
    let server = serve_with(&runtime, auth);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    // The longest-lived token that passes now: it says it was issued the
    // leeway from now and lives for the cap from then. It passes until its
    // expiry plus the leeway: now plus the cap plus twice the leeway.
    let now = wall();
    let expires = after(now, leeway + cap);
    let ends = after(expires, leeway);
    let token = token_at(&keys, 7, after(now, leeway), expires);
    for (edge, client) in clients.iter_mut().enumerate() {
        client.set_credential(token.clone());
        answered_on(edge, &balance(client));
    }

    // The time given is far earlier than the token's expiry.
    server
        .revoke_token([7; 16], after(now, Duration::from_secs(2)))
        .expect("every edge takes the revoke");
    assert_eq!(
        refused_on(0, &balance(&mut clients[0])),
        "revoked credential"
    );
    // Past the cap and one leeway from the revoke, though not past the
    // token's end, another revoke has every edge forget the ids that have
    // run out: the token is refused on every edge.
    sleep_until(after(now, cap + leeway + Duration::from_secs(2)));
    server
        .revoke_token([8; 16], after(wall(), HOUR))
        .expect("every edge takes the revoke");
    for (edge, client) in clients.iter_mut().enumerate() {
        let reply = balance(client);
        let asked = wall();
        let detail = refused_on(edge, &reply);
        if asked < ends {
            assert_eq!(detail, "revoked credential", "edge {edge}");
        } else {
            // A machine too slow to ask before the token's end learns
            // nothing here: it has expired.
            println!("edge {edge} was asked after the token's end");
            assert!(detail.contains("credential"), "edge {edge}: {detail}");
        }
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

/// The id of sixteen bytes whose first eight are `n`, big-endian.
fn nth_id(n: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}

#[test]
fn a_revoke_a_full_table_turns_down_is_refused_with_its_reason_and_every_id_stays_held() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    // Without a cap no revoked id runs out: fill partition 0's system table
    // so the table each edge starts with is full for good.
    let system = runtime.system();
    let mut n = 0u64;
    while (n as usize) < MAX_REVOKED {
        let end = (n + 128).min(MAX_REVOKED as u64);
        let entries = (n..end)
            .map(|i| (nth_id(i).to_vec(), Timestamp(u64::MAX)))
            .collect();
        system
            .write(1, entries, Duration::from_secs(10))
            .expect("the system table accepts up to MAX_REVOKED entries");
        n = end;
    }
    let server = serve(&runtime, &keys);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let token = token(&keys, 7, after(wall(), HOUR));
    let held = token_at(&keys, 0, wall(), after(wall(), HOUR));
    assert_eq!(&nth_id(0), &[0; 16], "the first id held");
    for (edge, client) in clients.iter_mut().enumerate() {
        client.set_credential(token.clone());
        answered_on(edge, &balance(client));
    }

    let refused = server.revoke_token([7; 16], after(wall(), HOUR));
    assert_eq!(
        refused,
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Full
        })
    );
    println!("{}", refused.unwrap_err());
    // The token was not revoked, and no id was dropped to make room.
    for (edge, client) in clients.iter_mut().enumerate() {
        answered_on(edge, &balance(client));
        client.set_credential(held.clone());
        assert_eq!(refused_on(edge, &balance(client)), "revoked credential");
        client.set_credential(token.clone());
    }
    // An id unrevoked makes room for one, on every edge.
    let applied = server.unrevoke_token(nth_id(1)).unwrap();
    assert_eq!((applied.edges, applied.checks), (EDGES, EDGES));
    let applied = server
        .revoke_token([7; 16], after(wall(), HOUR))
        .expect("room for one on every edge");
    assert_eq!((applied.edges, applied.checks), (EDGES, EDGES));
    for (edge, client) in clients.iter_mut().enumerate() {
        assert_eq!(refused_on(edge, &balance(client)), "revoked credential");
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_revoke_until_a_time_is_refused_on_every_edge_only_once_the_leeway_after_it_has_passed() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let leeway = Duration::from_secs(60);
    let server = serve_with(
        &runtime,
        TokenAuth::new(keys.clone()).leeway(leeway).unwrap(),
    );
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let token = token(&keys, 7, after(wall(), HOUR));
    for (edge, client) in clients.iter_mut().enumerate() {
        client.set_credential(token.clone());
        answered_on(edge, &balance(client));
    }

    // A token that expired a leeway ago cannot pass now: the time is
    // refused, the caller is told why, and the token still passes.
    let refused = server.revoke_token([7; 16], before(wall(), leeway));
    assert_eq!(
        refused,
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Passed
        })
    );
    println!("{}", refused.unwrap_err());
    for (edge, client) in clients.iter_mut().enumerate() {
        answered_on(edge, &balance(client));
    }
    // One that expired half a leeway ago could still pass: the time is
    // taken on every edge.
    let applied = server
        .revoke_token([7; 16], before(wall(), leeway / 2))
        .expect("every edge takes a time within the leeway");
    assert_eq!((applied.edges, applied.checks), (EDGES, EDGES));
    for (edge, client) in clients.iter_mut().enumerate() {
        assert_eq!(refused_on(edge, &balance(client)), "revoked credential");
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn keys_that_bind_a_held_id_to_another_secret_are_refused_on_every_edge() {
    let runtime = runtime();
    let handle = runtime.handle();
    let held = Keys::new(1, &[0x11; 32]).unwrap();
    let server = serve(&runtime, &held);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let under_held = token(&held, 7, after(wall(), HOUR));
    let mut subs = Vec::new();
    for client in &mut clients {
        client.set_credential(under_held.clone());
        let (sub, reply) = client.subscribe("acct").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        subs.push(sub);
    }

    let rebound = Keys::new(1, &[0x99; 32]).unwrap();
    let refused = server.rotate_token_keys(rebound.clone());
    assert_eq!(
        refused,
        Err(ChangeError::Refused {
            edge: 0,
            reason: ChangeRefusal::Rebound { key: 1 }
        }),
        "the caller is told which key"
    );
    println!("{}", refused.unwrap_err());
    // Nothing changed on any edge: the subscriptions made under the held
    // key go on, the held key verifies, and the new secret does not.
    match handle.command("acct", Command::Deposit(5)).wait() {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
    for ((edge, client), sub) in clients.iter_mut().enumerate().zip(subs) {
        let pushed = client.recv().unwrap();
        assert_eq!(pushed.request, sub, "edge {edge}");
        assert!(
            matches!(pushed.reply, Reply::Push { .. }),
            "edge {edge}: {pushed:?}"
        );
        answered_on(edge, &balance(client));
        client.set_credential(token(&rebound, 8, after(wall(), HOUR)));
        assert_eq!(refused_on(edge, &balance(client)), "invalid credential");
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn removing_a_key_ends_on_every_edge_the_subscriptions_made_under_tokens_it_signed() {
    let runtime = runtime();
    let handle = runtime.handle();
    let one = Keys::new(1, &[0x11; 32]).unwrap();
    let two = Keys::new(2, &[0x22; 32]).unwrap();
    let mut both = one.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let server = serve(&runtime, &both);
    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, &mut spare);
    let expires = after(wall(), HOUR);
    let mut subs = Vec::new();
    for client in &mut clients {
        client.set_credential(token(&one, 7, expires));
        let (sub, reply) = client.subscribe("acct").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        subs.push(sub);
    }
    // One made under the other key, on the first edge.
    let other = &mut clients[0];
    other.set_credential(token(&two, 8, expires));
    let (kept, reply) = other.subscribe("other").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");

    let applied = server
        .rotate_token_keys(two.clone())
        .expect("every edge takes the keys");
    assert_eq!(applied.edges, EDGES);
    for ((edge, client), sub) in clients.iter_mut().enumerate().zip(subs) {
        let ended = client
            .recv()
            .unwrap_or_else(|e| panic!("edge {edge}: the subscription did not end: {e}"));
        assert_eq!(ended.request, sub, "edge {edge}");
        assert!(
            refused_on(edge, &ended.reply).contains("no longer accepted"),
            "{ended:?}"
        );
    }
    // The other key's subscription stays, and a token the removed key
    // signed is refused on every edge.
    match handle.command("other", Command::Deposit(5)).wait() {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
    let pushed = clients[0].recv().unwrap();
    assert_eq!(pushed.request, kept);
    assert!(matches!(pushed.reply, Reply::Push { .. }), "{pushed:?}");
    for (edge, client) in clients.iter_mut().enumerate() {
        client.set_credential(token(&one, 9, expires));
        assert_eq!(refused_on(edge, &balance(client)), "invalid credential");
    }
    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}
