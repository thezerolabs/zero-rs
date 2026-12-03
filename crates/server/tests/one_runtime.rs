//! A server and the embedding program on one runtime: what each of them is
//! told of the same request, and what servers started one after another on
//! the runtime are given.

use std::net::SocketAddr;
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, Message, Outbound, Reply};
use zr_gateway::codec::encode_outbound;
use zr_runtime::{Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::ledger::Query;

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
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
fn the_embedding_program_is_told_of_a_position_of_another_partition_what_a_client_is() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();
    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // A position of one partition, and a key kept in another.
    let position = match client.command("deposit", "savings", "5").unwrap() {
        Reply::Accepted { position, .. } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    };
    let key = (0..)
        .map(|i| format!("key-{i}"))
        .find(|key| handle.partition_of(key.as_bytes()) != position.partition)
        .unwrap();

    // What a client of the server is told when it asks after it.
    let queried = client
        .call(Message::query(0, "balance", key.clone(), "").with_after(position))
        .unwrap();
    let (_, subscribed) = client.subscribe_after(key.clone(), position).unwrap();
    assert!(matches!(queried, Reply::Refused(_)), "{queried:?}");
    assert_eq!(wire(&subscribed), wire(&queried));

    // The embedding program is told the same, to the byte.
    let refused = |outcome: Option<Outcome<Ledger>>| match outcome {
        Some(Outcome::Refused(refusal)) => Reply::Refused(refusal),
        other => panic!("expected a refusal, got {other:?}"),
    };
    let by_query = refused(Some(
        handle
            .query_after(key.clone(), position, Query::Balance)
            .wait(),
    ));
    let by_subscription = refused(
        handle
            .subscribe_after(key.clone(), position)
            .recv_timeout(Duration::from_secs(10))
            .unwrap(),
    );
    for (how, reply) in [("query", &by_query), ("subscription", &by_subscription)] {
        assert_eq!(
            wire(reply),
            wire(&queried),
            "the embedding program's {how} was told {reply:?}, a client {queried:?}"
        );
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn servers_started_one_after_another_on_a_runtime_take_its_ports_for_good() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.max_edges = 3)
        .start()
        .unwrap();
    // A server takes a port of the runtime for its edge, and the port is
    // not given out again once the server stops: an answer on its way to
    // it would reach whoever had it next.
    for _ in 0..2 {
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .start()
            .unwrap();
        let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let deposit = client.command("deposit", "savings", "1").unwrap();
        assert!(matches!(deposit, Reply::Accepted { .. }), "{deposit:?}");
        server.shutdown();
    }
    // The share of each partition's queue is worked out for every port
    // made, those that are gone too, and the embedding program as one more.
    let port = runtime.edge(|| {}).unwrap();
    let queue = runtime.config().request_queue;
    assert_eq!(port.share(), (queue - queue / 8) / 4);
    assert_eq!(runtime.handle().share(), Some(port.share()));
    // Past the most ports, a server is refused at its start.
    match Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
    {
        Err(error) => assert_eq!(
            error.to_string(),
            "bad configuration: all 3 edge ports have been given out"
        ),
        Ok(_) => panic!("a server started with no port left"),
    }
    drop(port);
    runtime.shutdown();
}

#[test]
fn the_embedding_program_is_held_to_a_share_only_while_a_port_is_alive() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = runtime.handle();
    assert_eq!(handle.share(), None, "no port made yet");
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    assert!(handle.share().is_some(), "the server's port is alive");
    // Once the server has stopped, its port is gone, and nothing is left
    // to make room for.
    server.shutdown();
    assert_eq!(handle.share(), None, "the server's port is gone");
    let port = runtime.edge(|| {}).unwrap();
    assert!(handle.share().is_some(), "a port made by hand is alive");
    drop(port);
    assert_eq!(handle.share(), None, "every port is gone");
    runtime.shutdown();
}
