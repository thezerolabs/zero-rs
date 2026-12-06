//! What the server's hello tells a client of the native protocol: the
//! number of partitions and the idle timeout on every listener, and how
//! keys are placed only on a listener that tells routing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server, ServerError, TlsSettings};
use zr_core::{Partitioner, RoutingHash, RoutingSeed};
use zr_runtime::{DirStorage, Runtime};
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_wire::frame::{self, ClientHello, Direction, FrameDecoder, FrameLimits, ServerHello};

const SEED: [u8; 16] = *b"a seed to tell R";

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A runtime of four partitions, with `seed` if there is one.
fn runtime(seed: Option<RoutingSeed>) -> Runtime<Ledger> {
    let storage = match seed {
        Some(seed) => DirStorage::memory().routing_seed(seed),
        None => DirStorage::memory(),
    };
    Runtime::builder(Ledger)
        .partitions(4)
        .storage(storage)
        .start()
        .unwrap()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

/// Connects to `addr`, says hello as a client of this version and reads
/// the server's.
fn hello(addr: SocketAddr) -> ServerHello {
    hello_on(connect(addr))
}

/// Connects to `addr` over TLS, choosing the native protocol by ALPN, and
/// reads the server's hello as [`hello`] does.
fn hello_tls(addr: SocketAddr) -> ServerHello {
    let config = zr_transport::insecure_client_config(&[zr_wire::ALPN]);
    let name = ServerName::try_from("localhost").unwrap();
    hello_on(StreamOwned::new(
        ClientConnection::new(config, name).unwrap(),
        connect(addr),
    ))
}

/// Says hello on `stream` and reads the server's.
fn hello_on(mut stream: impl Read + Write) -> ServerHello {
    let ours = ClientHello {
        version: zr_wire::VERSION,
        capabilities: 0,
        max_frame: 1 << 20,
    };
    let mut out = zr_wire::PREFACE.to_vec();
    frame::put_ping(&mut out, &ours.encode()).unwrap();
    stream.write_all(&out).unwrap();
    let mut decoder = FrameDecoder::new(Direction::ToClient, FrameLimits::default());
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).unwrap();
        assert!(n > 0, "the server closed the connection");
        let mut input = &chunk[..n];
        if let Some(got) = decoder.decode(&mut input).unwrap() {
            assert_eq!(got.kind, frame::HELLO);
            return ServerHello::parse(&got.body).unwrap();
        }
    }
}

#[test]
fn every_native_client_is_told_the_partitions_and_the_idle_timeout_and_not_how_keys_are_placed() {
    let runtime = runtime(Some(RoutingSeed::from_bytes(SEED)));
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .configure(|config| config.wire.idle_timeout = 45_000_000_000)
        .start()
        .unwrap();
    let told = hello(server.addr(Protocol::Native).unwrap());
    assert_eq!(
        (told.partitions, told.routing, told.idle_timeout_ms),
        (Some(4), None, Some(45_000))
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_listener_that_tells_routing_tells_how_the_server_places_keys() {
    let seed = RoutingSeed::from_bytes(SEED);
    for (seed, placement) in [
        (Some(seed), RoutingHash::SipHash13(seed.routing_key())),
        (None, RoutingHash::Hash64),
    ] {
        let runtime = runtime(seed);
        // The first listener tells it, the second does not.
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .listen(Protocol::Native, local())
            .tell_routing(0)
            .start()
            .unwrap();
        let addrs: Vec<SocketAddr> = server.addrs().iter().map(|(_, addr)| *addr).collect();
        assert_eq!(addrs.len(), 2);
        let told = hello(addrs[0]);
        assert_eq!(
            (told.partitions, told.routing, told.idle_timeout_ms),
            (Some(4), Some(placement), Some(60_000))
        );
        assert_eq!(hello(addrs[1]).routing, None);
        // A client that places keys as it was told places each where the
        // server does.
        let client = Partitioner::with_routing_hash(4, placement);
        let handle = runtime.handle();
        assert_eq!(handle.routing_hash(), placement);
        for i in 0..1000 {
            let key = format!("account-{i}");
            assert_eq!(
                client.partition_of(key.as_bytes()),
                handle.partition_of(key.as_bytes()),
                "{key}"
            );
        }
        server.shutdown();
        runtime.shutdown();
    }
}

#[test]
fn an_https_listener_that_tells_routing_tells_a_native_client_of_alpn_zr1() {
    let seed = RoutingSeed::from_bytes(SEED);
    let runtime = runtime(Some(seed));
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .tell_routing(0)
        .start()
        .unwrap();
    let told = hello_tls(server.addr(Protocol::Https).unwrap());
    assert_eq!(
        (told.partitions, told.routing),
        (Some(4), Some(RoutingHash::SipHash13(seed.routing_key())))
    );
    server.shutdown();
    runtime.shutdown();
}

/// Whether `refused` is a configuration that names `tell_routing`.
fn names_tell_routing(refused: &ServerError) -> bool {
    matches!(refused, ServerError::Config(why) if why.contains("tell_routing"))
}

#[test]
fn only_a_native_or_https_listener_can_tell_routing() {
    let runtime = runtime(None);
    for protocol in [
        Protocol::Http,
        Protocol::Http3,
        Protocol::Mqtt,
        Protocol::Smtp,
        Protocol::Smtps,
    ] {
        let refused = Server::builder(&runtime)
            .listen(protocol, local())
            .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
            .tell_routing(0)
            .start()
            .err()
            .unwrap_or_else(|| panic!("{protocol:?} started"));
        assert!(names_tell_routing(&refused), "{protocol:?}: {refused}");
    }
    // Nor can a listener that is not there.
    let refused = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .tell_routing(1)
        .start()
        .err()
        .expect("a server that names a listener it does not have");
    assert!(names_tell_routing(&refused), "{refused}");
    runtime.shutdown();
}
