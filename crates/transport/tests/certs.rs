//! The certificates a server presents: chosen by the name the client asks
//! for, and replaced while the server runs. Handshakes run in memory.

use std::sync::Arc;

use zero_rs_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use zero_rs_transport::rustls::{ClientConnection, ConnectionCommon, ServerConnection};
use zero_rs_transport::rustls::{ServerConfig, SideData};
use zero_rs_transport::{CertTable, ServerCerts, insecure_client_config, server_config_from};

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// A certificate for `names`, signed by itself, and its key.
fn issue(names: &[&str]) -> Pair {
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    (vec![cert.cert.der().clone()], key)
}

fn copy(pair: &Pair) -> Pair {
    (pair.0.clone(), pair.1.clone_key())
}

/// Moves what `from` has to send into `to`, and has `to` take it.
fn pump<A: SideData, B: SideData>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>) {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
}

/// A handshake, in memory, of a client that asks for `name` with a server
/// of `config`. The client takes any certificate, and is a new client each
/// time, so that no session is resumed.
fn handshake(config: &Arc<ServerConfig>, name: &str) -> (ClientConnection, ServerConnection) {
    let name = ServerName::try_from(name.to_string()).unwrap();
    let mut c = ClientConnection::new(insecure_client_config(&[b"zr"]), name).unwrap();
    let mut s = ServerConnection::new(config.clone()).unwrap();
    for _ in 0..8 {
        pump(&mut c, &mut s);
        pump(&mut s, &mut c);
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    (c, s)
}

/// The certificate the client was given.
fn presented(c: &ClientConnection) -> CertificateDer<'static> {
    c.peer_certificates().unwrap()[0].clone().into_owned()
}

/// Sends `n` messages each way on a connection that is through its
/// handshake, and checks they arrive.
fn exchange(c: &mut ClientConnection, s: &mut ServerConnection, n: usize) {
    use std::io::{Read, Write};
    let mut got = vec![0u8; 64];
    for i in 0..n {
        let message = format!("message {i}");
        c.writer().write_all(message.as_bytes()).unwrap();
        pump(c, s);
        let k = s.reader().read(&mut got).unwrap();
        assert_eq!(&got[..k], message.as_bytes());
        s.writer().write_all(message.as_bytes()).unwrap();
        pump(s, c);
        let k = c.reader().read(&mut got).unwrap();
        assert_eq!(&got[..k], message.as_bytes());
    }
}

#[test]
fn each_name_gets_its_own_certificate_and_any_other_name_the_default() {
    let default = issue(&["localhost"]);
    let a = issue(&["a.test"]);
    let b = issue(&["b.test", "www.b.test"]);
    let mut table = CertTable::new(default.0.clone(), default.1).unwrap();
    table.name("a.test", a.0.clone(), a.1).unwrap();
    table.name("B.Test", copy(&b).0, copy(&b).1).unwrap();
    table.name("www.b.test", b.0.clone(), b.1).unwrap();
    let certs = Arc::new(ServerCerts::new(table));
    let config = server_config_from(certs, None, &[b"zr"], false).unwrap();
    let cases = [
        ("a.test", &a.0[0]),
        ("b.test", &b.0[0]),
        ("WWW.B.TEST", &b.0[0]),
        ("c.test", &default.0[0]),
        ("test", &default.0[0]),
        // An address is not sent as a name: the client asks for none.
        ("127.0.0.1", &default.0[0]),
    ];
    for (name, expected) in cases {
        let (c, _s) = handshake(&config, name);
        assert_eq!(&presented(&c), expected, "a client that asks for {name}");
    }
}

#[test]
fn a_replaced_table_reaches_the_next_handshake_and_leaves_an_open_connection_alone() {
    let old = issue(&["a.test"]);
    let new = issue(&["a.test"]);
    let certs = Arc::new(ServerCerts::new(
        CertTable::new(old.0.clone(), old.1).unwrap(),
    ));
    let config = server_config_from(certs.clone(), None, &[b"zr"], false).unwrap();
    let (mut c1, mut s1) = handshake(&config, "a.test");
    assert_eq!(presented(&c1), old.0[0]);

    certs.replace(CertTable::new(new.0.clone(), new.1).unwrap());
    // The open connection goes on, with the certificate it was given.
    exchange(&mut c1, &mut s1, 3);
    assert_eq!(presented(&c1), old.0[0]);
    // The next handshake, through the same configuration, gets the new one.
    let (mut c2, mut s2) = handshake(&config, "a.test");
    assert_eq!(presented(&c2), new.0[0]);
    exchange(&mut c2, &mut s2, 3);
}

#[test]
fn a_handshake_reads_the_table_once_and_what_the_connection_carries_after_it_never() {
    let pair = issue(&["a.test"]);
    let certs = Arc::new(ServerCerts::new(CertTable::new(pair.0, pair.1).unwrap()));
    let config = server_config_from(certs.clone(), None, &[b"zr"], false).unwrap();
    assert_eq!(certs.lookups(), 0);
    let (mut c, mut s) = handshake(&config, "a.test");
    assert_eq!(certs.lookups(), 1);
    exchange(&mut c, &mut s, 1000);
    assert_eq!(certs.lookups(), 1);
    let _second = handshake(&config, "b.test");
    assert_eq!(certs.lookups(), 2);
}

#[test]
fn a_table_refuses_what_could_not_be_served() {
    let a = issue(&["a.test"]);
    let b = issue(&["b.test"]);
    let mut table = CertTable::new(a.0.clone(), a.1.clone_key()).unwrap();
    // A name that is not a DNS name.
    for name in ["not a name!", "", "a..test", "*.test"] {
        let got = table.name(name, a.0.clone(), a.1.clone_key());
        assert!(got.is_err(), "the name {name:?} was taken");
    }
    // A certificate that is not for the name.
    assert!(table.name("b.test", a.0.clone(), a.1.clone_key()).is_err());
    // A key that is not the certificate's.
    assert!(table.name("b.test", b.0.clone(), a.1.clone_key()).is_err());
    assert!(CertTable::new(a.0.clone(), b.1.clone_key()).is_err());
    // No certificate at all.
    assert!(CertTable::new(Vec::new(), a.1.clone_key()).is_err());
    // What was refused was not added: a client that asks for b.test gets
    // the default.
    let certs = ServerCerts::new(table);
    assert_eq!(certs.choose(Some("b.test")).cert[0], a.0[0]);
}
