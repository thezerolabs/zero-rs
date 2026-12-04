//! What a client of one tenant is told when it asks to read after a position
//! it cannot read after, end to end over a real socket.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_server::{Protocol, Server};
use zr_client::{Client, Lsn, Message, Outbound, Position, RefusalCode, Reply};
use zr_gateway::codec::{decode_outbound, encode_outbound};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_runtime::Runtime;
use zr_tenancy::TenantCheck;
use zr_testkit::Ledger;
use zr_wire::{PREFACE, frame};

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

/// Sends `message` as `principal` on a connection of its own, as the first
/// request after the opening bytes and the hello of a client of this version
/// that takes no batches, so that the reply is a frame of its own, and
/// returns the reply frame exactly as it was read from the socket.
fn reply_frame(addr: SocketAddr, principal: &str, message: Message) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut out = PREFACE.to_vec();
    let hello = frame::ClientHello {
        version: zr_wire::VERSION,
        capabilities: frame::CAP_NOT_LEADER,
        max_frame: 1 << 20,
    };
    frame::put_ping(&mut out, &hello.encode()).unwrap();
    frame::put_message(
        &mut out,
        &message.with_credential(principal.to_string()),
        usize::MAX,
    )
    .unwrap();
    stream.write_all(&out).unwrap();
    loop {
        let mut header = [0u8; frame::HEADER_LEN];
        stream.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let mut body = vec![0u8; len - 1];
        stream.read_exact(&mut body).unwrap();
        match header[4] {
            frame::PONG | frame::HELLO => continue,
            frame::OUTBOUND => return [&header[..], &body[..]].concat(),
            other => panic!("expected the reply, got a frame of type {other}"),
        }
    }
}

/// The reply as it goes over the wire, with the request id set aside.
fn wire(reply: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    encode_outbound(
        &Outbound {
            request: 0,
            reply: reply.clone(),
            promised: None,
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
    // The same bytes reach her socket, the frame and all, whichever she
    // asked after, for a query and for a subscription alike.
    let mut frames = Vec::new();
    for after in [of_b, not_reached] {
        for message in [
            Message::query(1, "balance", key.clone(), "").with_after(after),
            Message::subscribe(1, key.clone()).with_after(after),
        ] {
            let read = reply_frame(addr, "alice", message);
            let outbound =
                decode_outbound(&Bytes::copy_from_slice(&read[frame::HEADER_LEN..])).unwrap();
            match &outbound.reply {
                Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::BadMessage),
                other => panic!("expected a refusal after {after:?}, got {other:?}"),
            }
            frames.push((after, read));
        }
    }
    for (after, read) in &frames[1..] {
        assert_eq!(
            read, &frames[0].1,
            "after {after:?}, and after {:?}",
            frames[0].0
        );
    }
    server.shutdown();
    runtime.shutdown();
}
