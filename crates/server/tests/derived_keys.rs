//! An idempotency key derived from what a protocol carried, end to end over
//! a real socket: with a routing seed, the key an HTTP value gives is
//! derived with the seed's derivation key, so it is not the key that value
//! gave before seeds, which any client could send as a key of its own; with
//! no seed it is that key, as it was.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, IdemKey, Reply};
use zr_core::RoutingSeed;
use zr_runtime::{DirStorage, Runtime};
use zr_testkit::Ledger;

/// The key HTTP gave the value `order-42` before seeds, and gives it still
/// with no seed.
const KEY_BEFORE_SEEDS: IdemKey = IdemKey(0x232a_4f46_f09a_f65a_f5d6_af6a_9a95_5546);

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Reads the status and the `content-length` body of one response.
fn read_response(reader: &mut impl BufRead) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (status, String::from_utf8(body).unwrap())
}

/// Sends one request on a fresh connection, with `idem` as its
/// idempotency key if there is one, and reads the status and body.
fn http(addr: SocketAddr, target: &str, idem: Option<&str>, body: &str) -> (u16, String) {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let method = if idem.is_some() { "POST" } else { "GET" };
    let idem = idem
        .map(|value| format!("idempotency-key: {value}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nhost: test\r\n{idem}content-length: {}\r\n\r\n{body}",
        body.len()
    );
    (&stream).write_all(request.as_bytes()).unwrap();
    read_response(&mut BufReader::new(stream))
}

/// The balances one runtime answers with, in turn: a deposit of 5 over
/// HTTP with the value `order-42`; a deposit of 7 over the native protocol
/// with [`KEY_BEFORE_SEEDS`]; the HTTP deposit again; a deposit of 9 over
/// HTTP with that key's 32 hex digits, which are the key itself; and the
/// balance.
fn balances(runtime: Runtime<Ledger>) -> [String; 5] {
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let web = server.addr(Protocol::Http).unwrap();
    let deposit = |amount: &str, idem: &str| {
        let (status, body) = http(web, "/c/deposit?key=acct", Some(idem), amount);
        assert_eq!(status, 200, "{body}");
        body
    };
    let first = deposit("5", "order-42");
    let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let native = match client
        .command_idem("deposit", "acct", "7".to_string(), KEY_BEFORE_SEEDS)
        .unwrap()
    {
        Reply::Accepted { body, .. } => String::from_utf8(body.to_vec()).unwrap(),
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    };
    let again = deposit("5", "order-42");
    let raw = deposit("9", &format!("{:032x}", KEY_BEFORE_SEEDS.0));
    let (status, balance) = http(web, "/q/balance?key=acct", None, "");
    assert_eq!(status, 200, "{balance}");
    server.shutdown();
    runtime.shutdown();
    [first, native, again, raw, balance]
}

#[test]
fn with_a_seed_a_value_sent_over_http_does_not_meet_the_key_it_gave_before_seeds() {
    let seed = RoutingSeed::from_bytes(*b"derived key seed");
    let runtime = Runtime::builder(Ledger)
        .storage(DirStorage::memory().routing_seed(seed))
        .start()
        .unwrap();
    // The native deposit is carried out, and the HTTP deposit sent again is
    // a repeat of the first. Thirty-two hex digits are a key as they are, so
    // the last deposit is a repeat of the native one.
    assert_eq!(balances(runtime), ["5", "12", "5", "12", "12"]);
}

#[test]
fn with_no_seed_a_value_sent_over_http_gives_the_key_it_gave_before_seeds() {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    // Every deposit after the first is a repeat of it.
    assert_eq!(balances(runtime), ["5", "5", "5", "5", "5"]);
}
