//! What a client of one tenant is told when it asks to read after a position
//! it cannot read after, end to end over a real socket.

use std::net::SocketAddr;
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, Lsn, Message, Outbound, Position, RefusalCode, Reply};
use zr_gateway::codec::encode_outbound;
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_runtime::Runtime;
use zr_tenancy::TenantCheck;
use zr_testkit::Ledger;

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Takes the credential as the principal.
struct Bearer;

impl Check for Bearer {
    fn name(&self) -> &'static str {
        "bearer"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        message.principal = message.credential.clone();
        Verdict::Pass
    }
}

fn connect_as(addr: SocketAddr, principal: &str) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.set_credential(principal.to_string());
    client
}

/// The reply as it goes over the wire, with the request id set aside.
fn wire(reply: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    encode_outbound(
        &Outbound {
            request: 0,
            reply: reply.clone(),
        },
        &mut out,
    );
    out
}

#[test]
fn a_tenant_is_told_the_same_of_a_position_not_reached_and_of_another_tenants_position() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .checks(|_| {
            let tenants = TenantCheck::new()
                .principal("alice", "tenant-a")
                .unwrap()
                .principal("bob", "tenant-b")
                .unwrap();
            Checks::new()
                .with(Slot::Authenticate, Box::new(Bearer))
                .with(Slot::Tenant, Box::new(tenants))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();

    // Bob, of tenant B, writes, and is told a position of his key's
    // partition.
    let mut bob = connect_as(addr, "bob");
    let of_b = match bob.command("deposit", "savings", "5").unwrap() {
        Reply::Accepted { position, .. } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    };
    // A key of Alice's, of tenant A, that is kept in another partition.
    let key = (0..)
        .map(|i| format!("key-{i}"))
        .find(|k| {
            let isolated = [b"tenant-a\x1F".as_slice(), k.as_bytes()].concat();
            handle.partition_of(&isolated) != of_b.partition
        })
        .unwrap();
    let mut alice = connect_as(addr, "alice");
    let of_a = match alice.command("deposit", key.clone(), "7").unwrap() {
        Reply::Accepted { position, .. } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    };
    assert_ne!(of_a.partition, of_b.partition);
    // A position she was given is read after.
    let answer = alice
        .call(Message::query(0, "balance", key.clone(), "").with_after(of_a))
        .unwrap();
    assert!(matches!(answer, Reply::Answer { .. }), "{answer:?}");

    // Bob's position, and one her key's partition has not reached.
    let not_reached = Position {
        partition: of_a.partition,
        lsn: Lsn(of_a.lsn.0 + 1_000_000),
    };
    let mut told = Vec::new();
    for after in [of_b, not_reached] {
        let queried = alice
            .call(Message::query(0, "balance", key.clone(), "").with_after(after))
            .unwrap();
        let (_, subscribed) = alice.subscribe_after(key.clone(), after).unwrap();
        for reply in [queried, subscribed] {
            match &reply {
                Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::BadMessage),
                other => panic!("expected a refusal after {after:?}, got {other:?}"),
            }
            told.push((after, reply));
        }
    }
    for (after, reply) in &told[1..] {
        assert_eq!(
            wire(reply),
            wire(&told[0].1),
            "after {after:?}: {reply:?}, and after {:?}: {:?}",
            told[0].0,
            told[0].1
        );
    }
    server.shutdown();
    runtime.shutdown();
}
