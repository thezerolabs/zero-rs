//! The limits of the native protocol against the gateway's, checked when a
//! server starts.

use std::net::SocketAddr;

use zero_rs_server::{Protocol, Server, ServerError};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Why the server would not start, which it must not.
fn refused(result: Result<Server, ServerError>) -> String {
    match result {
        Err(ServerError::Config(why)) => why,
        Err(other) => panic!("{other:?}"),
        Ok(server) => {
            server.shutdown();
            panic!("the server started")
        }
    }
}

#[test]
fn a_server_whose_gateway_allows_a_message_its_frames_refuse_does_not_start() {
    let runtime = runtime();
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .configure(|config| config.limits.max_payload = 2 << 20)
            .start(),
    );
    assert!(why.contains("max_payload"), "{why}");
    assert!(why.contains("max_frame"), "{why}");

    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .configure(|config| config.wire.max_blob_frame = 1 << 20)
            .start(),
    );
    assert!(why.contains("max_blob"), "{why}");
    assert!(why.contains("max_blob_frame"), "{why}");
    runtime.shutdown();
}

#[test]
fn the_default_limits_compose_and_a_server_without_the_protocol_is_not_held_to_them() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .expect("the defaults compose");
    server.shutdown();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| config.limits.max_payload = 2 << 20)
        .start()
        .expect("no listener speaks the native protocol");
    server.shutdown();
    runtime.shutdown();
}
