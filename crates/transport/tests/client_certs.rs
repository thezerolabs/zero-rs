//! A server that asks its clients for a certificate: whether it serves one
//! that sends none, the name of one that does, and roots and revocation
//! lists replaced while it runs. TLS links joined in memory.

mod common;

use std::sync::Arc;

use common::{Wire, events};
use zero_rs_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use zero_rs_transport::rustls;
use zero_rs_transport::{
    ByteLink, CertTable, ClientAuth, ClientCerts, ServerCerts, TlsClientLink, TlsLink,
    server_config_from,
};
use zr_gateway::{CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamId};

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// A certificate authority, which also signs revocation lists.
struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new(name: &str) -> Authority {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Authority { cert, key }
    }

    fn roots(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.der().clone()]
    }

    /// A certificate with serial number `serial` (under 128) whose subject
    /// has the common name `common` and the alternative DNS names `names`.
    fn issue(&self, serial: u8, common: &str, names: &[&str]) -> Pair {
        assert!(serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    /// A revocation list that names the certificates with these serial
    /// numbers.
    fn crl(&self, serials: &[u8]) -> CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
            crl_number: rcgen::SerialNumber::from_slice(&[1]),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|&serial| rcgen::RevokedCertParams {
                    serial_number: rcgen::SerialNumber::from_slice(&[serial]),
                    revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params
            .signed_by(&self.cert, &self.key)
            .unwrap()
            .der()
            .clone()
    }
}

/// The server's side: its own certificate, from the authority `ca`, and
/// what it asks of its clients.
struct Server {
    clients: Arc<ClientCerts>,
    config: Arc<rustls::ServerConfig>,
}

fn server(ca: &Authority, clients: ClientCerts, auth: ClientAuth) -> Server {
    let (chain, key) = ca.issue(1, "server", &["localhost"]);
    let certs = Arc::new(ServerCerts::new(CertTable::new(chain, key).unwrap()));
    let clients = Arc::new(clients);
    let config = server_config_from(certs, Some(clients.verifier(auth)), &[b"zr"], false).unwrap();
    Server { clients, config }
}

/// A client that trusts `ca` and presents `identity`, if it has one.
fn client(ca: &Authority, identity: Option<Pair>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"zr".to_vec()];
    Arc::new(config)
}

/// A connection from `client` to `server`, run until neither side has
/// anything more to send. Returns both ends and what each reported.
fn connect(
    server: &Server,
    client: Arc<rustls::ClientConfig>,
) -> (TlsClientLink, TlsLink, Vec<ConnEvent>, Vec<ConnEvent>, Wire) {
    let mut c = TlsClientLink::new(client, "localhost", ConnInfo::memory(1)).unwrap();
    let mut s = TlsLink::new(server.config.clone(), ConnInfo::memory(2)).unwrap();
    let mut wire = Wire::new();
    wire.run(&mut c, &mut s);
    let (from_c, from_s) = (events(&mut c), events(&mut s));
    (c, s, from_c, from_s, wire)
}

/// Whether the events say the connection was refused.
fn refused(events: &[ConnEvent]) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            ConnEvent::Closed {
                reason: CloseReason::Failed(_)
            } | ConnEvent::Closed {
                reason: CloseReason::Peer { .. }
            }
        )
    })
}

/// Sends `n` messages each way over a connection that is through its
/// handshake.
fn exchange(c: &mut TlsClientLink, s: &mut TlsLink, wire: &mut Wire, n: usize) {
    for i in 0..n {
        let message = format!("message {i}");
        send(c, s, wire, message.as_bytes());
        send(s, c, wire, message.as_bytes());
    }
}

/// Sends `message` from `from` to `to`, and checks that it arrives.
fn send(from: &mut dyn ByteLink, to: &mut dyn ByteLink, wire: &mut Wire, message: &[u8]) {
    let mut buf = [0u8; 64];
    assert_eq!(
        from.write(StreamId::SINGLE, message).unwrap(),
        message.len()
    );
    wire.run(from, to);
    let _ = events(to);
    assert_eq!(
        to.read(StreamId::SINGLE, &mut buf).unwrap(),
        Read::Data(message.len())
    );
    assert_eq!(&buf[..message.len()], message);
}

#[test]
fn an_optional_request_hands_on_a_clients_name_and_serves_a_client_without_a_certificate() {
    let ca = Authority::new("ours");
    let server = server(
        &ca,
        ClientCerts::new(ca.roots(), Vec::new()).unwrap(),
        ClientAuth::Optional,
    );
    let alice = ca.issue(5, "Alice", &["alice.clients.test"]);
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&server, client(&ca, Some(alice)));
    assert!(from_c.contains(&ConnEvent::Connected), "{from_c:?}");
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    // The first alternative name, on the side that took the connection.
    assert_eq!(s.verified_name().as_deref(), Some("alice.clients.test"));
    assert_eq!(c.verified_name(), None);
    // A certificate with no alternative name is known by its common name.
    let bob = ca.issue(6, "Bob", &[]);
    let (_, bob_s, _, from_s, _) = connect(&server, client(&ca, Some(bob)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(bob_s.verified_name().as_deref(), Some("Bob"));
    // A client without a certificate is served, and has no name.
    let (_, anon_s, _, from_s, _) = connect(&server, client(&ca, None));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(anon_s.verified_name(), None);
    // One check for each certificate sent, and none for what a connection
    // carries after its handshake.
    assert_eq!(server.clients.lookups(), 2);
    exchange(&mut c, &mut s, &mut wire, 500);
    assert_eq!(server.clients.lookups(), 2);
    assert_eq!(s.verified_name().as_deref(), Some("alice.clients.test"));
}

#[test]
fn a_required_request_refuses_a_client_without_a_certificate_and_both_refuse_another_authoritys() {
    let ca = Authority::new("ours");
    let theirs = Authority::new("theirs");
    for auth in [ClientAuth::Optional, ClientAuth::Required] {
        let server = server(&ca, ClientCerts::new(ca.roots(), Vec::new()).unwrap(), auth);
        let (_, s, _, from_s, _) = connect(&server, client(&ca, None));
        assert_eq!(
            refused(&from_s),
            auth == ClientAuth::Required,
            "{auth:?}: {from_s:?}"
        );
        assert_eq!(s.verified_name(), None);
        // A certificate is checked whether one was required or not.
        let stranger = theirs.issue(7, "Mallory", &["mallory.clients.test"]);
        let (_, s, _, from_s, _) = connect(&server, client(&ca, Some(stranger)));
        assert!(refused(&from_s), "{auth:?}: {from_s:?}");
        assert!(!from_s.contains(&ConnEvent::Connected), "{auth:?}");
        assert_eq!(s.verified_name(), None);
    }
}

#[test]
fn replaced_roots_and_lists_reach_the_next_handshake_and_leave_an_open_connection_alone() {
    let ca = Authority::new("ours");
    let other = Authority::new("other");
    let server = server(
        &ca,
        ClientCerts::new(ca.roots(), Vec::new()).unwrap(),
        ClientAuth::Required,
    );
    let alice = ca.issue(5, "Alice", &["alice.clients.test"]);
    let copy = |pair: &Pair| (pair.0.clone(), pair.1.clone_key());
    let (mut c, mut s, _, from_s, mut wire) = connect(&server, client(&ca, Some(copy(&alice))));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");

    // Alice's certificate goes on the list.
    server
        .clients
        .replace(ClientCerts::new(ca.roots(), vec![ca.crl(&[5])]).unwrap());
    exchange(&mut c, &mut s, &mut wire, 3);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(copy(&alice))));
    assert!(refused(&from_s), "{from_s:?}");
    let carol = ca.issue(8, "Carol", &["carol.clients.test"]);
    let (_, carol_s, _, from_s, _) = connect(&server, client(&ca, Some(copy(&carol))));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(
        carol_s.verified_name().as_deref(),
        Some("carol.clients.test")
    );

    // Another authority replaces this one: its clients are taken, and this
    // one's are not.
    server
        .clients
        .replace(ClientCerts::new(other.roots(), Vec::new()).unwrap());
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(carol)));
    assert!(refused(&from_s), "{from_s:?}");
    let dave = other.issue(9, "Dave", &["dave.clients.test"]);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(dave)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    exchange(&mut c, &mut s, &mut wire, 3);
}

#[test]
fn client_roots_and_lists_that_cannot_be_used_are_refused() {
    let ca = Authority::new("ours");
    assert!(ClientCerts::new(Vec::new(), Vec::new()).is_err());
    assert!(ClientCerts::new(vec![CertificateDer::from(vec![1u8, 2, 3])], Vec::new()).is_err());
    let garbage = CertificateRevocationListDer::from(vec![0x30u8, 3, 1, 2, 3]);
    assert!(ClientCerts::new(ca.roots(), vec![garbage]).is_err());
    assert!(ClientCerts::new(ca.roots(), vec![ca.crl(&[1])]).is_ok());
}

#[test]
fn over_quic_the_side_that_took_the_connection_has_the_clients_name_once_its_handshake_is_through()
{
    use common::quic::{CLIENT, Net, SERVER, connect};
    use zero_rs_transport::{QuicConfig, QuicEndpoint};

    let ca = Authority::new("ours");
    let (chain, key) = ca.issue(1, "server", &["localhost"]);
    let certs = Arc::new(ServerCerts::new(CertTable::new(chain, key).unwrap()));
    let clients = Arc::new(ClientCerts::new(ca.roots(), Vec::new()).unwrap());
    let verifier = clients.verifier(ClientAuth::Required);
    // Early data asked for, and not taken where a certificate is asked for.
    let server = server_config_from(certs, Some(verifier), &[b"h3"], true).unwrap();
    assert_eq!(server.max_early_data_size, 0);
    let mut net = Net::new();
    net.add(QuicEndpoint::new(QuicConfig::default(), None, [1; 32]).unwrap());
    net.add(QuicEndpoint::new(QuicConfig::default(), Some(server), [2; 32]).unwrap());
    let h3 = |identity: Pair| {
        let mut config = (*client(&ca, Some(identity))).clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        Arc::new(config)
    };
    let alice = h3(ca.issue(5, "Alice", &["alice.clients.test"]));
    let (made, accepted) = connect(&mut net, &alice, CLIENT, SERVER);
    assert_eq!(
        net.conn(SERVER, accepted).verified_name().as_deref(),
        Some("alice.clients.test")
    );
    assert_eq!(net.conn(CLIENT, made).verified_name(), None);
    let bob = h3(ca.issue(6, "Bob", &[]));
    let (_, accepted) = connect(&mut net, &bob, CLIENT, SERVER);
    assert_eq!(
        net.conn(SERVER, accepted).verified_name().as_deref(),
        Some("Bob")
    );
    assert_eq!(clients.lookups(), 2);
}
