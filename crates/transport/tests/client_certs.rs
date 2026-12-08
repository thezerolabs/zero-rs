//! A server that asks its clients for a certificate: whether it serves one
//! that sends none, the name of one that does, and roots and revocation
//! lists replaced while it runs. TLS links joined in memory.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Wire, events};
use zero_rs_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime,
};
use zero_rs_transport::rustls;
use zero_rs_transport::{
    ByteLink, CertTable, ClientAuth, ClientCerts, Crls, ServerCerts, TlsClientLink, TlsLink,
    server_config_from,
};
use zr_gateway::{CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamId, VerifiedName};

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

    /// A certificate as [`Authority::issue`] makes, with the subject
    /// alternative names `names` of any kind.
    fn issue_alt(&self, serial: u8, common: &str, names: Vec<rcgen::SanType>) -> Pair {
        assert!(serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = names;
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
        self.crl_until(serials, since_1970(2090, 1, 1))
    }

    /// A revocation list as [`Authority::crl`] makes, whose next update is
    /// `next` after 1970.
    fn crl_until(&self, serials: &[u8], next: Duration) -> CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(1970, 1, 1) + next,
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

/// How long after the start of 1970 `y`-`m`-`d` begins.
fn since_1970(y: i32, m: u8, d: u8) -> Duration {
    (rcgen::date_time_ymd(y, m, d) - rcgen::date_time_ymd(1970, 1, 1)).unsigned_abs()
}

/// How long after the start of 1970 it is now.
fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

/// A day.
const DAY: Duration = Duration::from_secs(86_400);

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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
    let alice = || Some(VerifiedName::Dns("alice.clients.test".into()));
    assert_eq!(s.verified_name(), alice());
    assert_eq!(c.verified_name(), None);
    // The chain the client sent, on that side alone.
    assert_eq!(s.client_chain().map(<[_]>::len), Some(1));
    assert_eq!(c.client_chain(), None);
    // A certificate with no alternative name is known by its common name,
    // and says so: a server takes such a name only if it was told to.
    let bob = ca.issue(6, "Bob", &[]);
    let (_, bob_s, _, from_s, _) = connect(&server, client(&ca, Some(bob)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(
        bob_s.verified_name(),
        Some(VerifiedName::CommonName("Bob".into()))
    );
    // A client without a certificate is served, and has no name.
    let (_, anon_s, _, from_s, _) = connect(&server, client(&ca, None));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(anon_s.verified_name(), None);
    assert_eq!(anon_s.client_chain(), None);
    // One check for each certificate sent, and none for what a connection
    // carries after its handshake.
    assert_eq!(server.clients.lookups(), 2);
    exchange(&mut c, &mut s, &mut wire, 500);
    assert_eq!(server.clients.lookups(), 2);
    assert_eq!(server.clients.rechecks(), 0);
    assert_eq!(s.verified_name(), alice());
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
fn replaced_roots_and_lists_reach_the_next_handshake_and_a_recheck_of_an_open_connection() {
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
    let alice_chain = s.client_chain().unwrap().to_vec();
    assert!(server.clients.trusts(&alice_chain));
    assert_eq!(server.clients.generation(), 0);

    // Alice's certificate goes on the list: the next handshake refuses it,
    // and so does a check of the open connection's chain, which is what a
    // server closes such a connection by. The link itself carries on until
    // the server closes it.
    server
        .clients
        .replace(ClientCerts::new(ca.roots(), vec![ca.crl(&[5])]).unwrap());
    assert!(!server.clients.trusts(&alice_chain));
    assert_eq!(server.clients.generation(), 1);
    exchange(&mut c, &mut s, &mut wire, 3);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(copy(&alice))));
    assert!(refused(&from_s), "{from_s:?}");
    let carol = ca.issue(8, "Carol", &["carol.clients.test"]);
    let (_, carol_s, _, from_s, _) = connect(&server, client(&ca, Some(copy(&carol))));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert_eq!(
        carol_s.verified_name(),
        Some(VerifiedName::Dns("carol.clients.test".into()))
    );
    let carol_chain = carol_s.client_chain().unwrap().to_vec();
    assert!(server.clients.trusts(&carol_chain));

    // Another authority replaces this one: its clients are taken, and this
    // one's are not, at a handshake or a recheck.
    server
        .clients
        .replace(ClientCerts::new(other.roots(), Vec::new()).unwrap());
    assert!(!server.clients.trusts(&carol_chain));
    assert_eq!(server.clients.generation(), 2);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(carol)));
    assert!(refused(&from_s), "{from_s:?}");
    let dave = other.issue(9, "Dave", &["dave.clients.test"]);
    let (_, dave_s, _, from_s, _) = connect(&server, client(&ca, Some(dave)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    assert!(server.clients.trusts(dave_s.client_chain().unwrap()));
    // Each recheck is counted; the handshakes are counted apart.
    assert_eq!(server.clients.rechecks(), 5);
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
        net.conn(SERVER, accepted).verified_name(),
        Some(VerifiedName::Dns("alice.clients.test".into()))
    );
    assert_eq!(net.conn(CLIENT, made).verified_name(), None);
    let bob = h3(ca.issue(6, "Bob", &[]));
    let (_, accepted) = connect(&mut net, &bob, CLIENT, SERVER);
    assert_eq!(
        net.conn(SERVER, accepted).verified_name(),
        Some(VerifiedName::CommonName("Bob".into()))
    );
    assert_eq!(clients.lookups(), 2);
}

#[test]
fn a_clients_name_is_typed_by_the_kind_of_its_first_alternative_name_or_else_is_its_common_name() {
    use rcgen::SanType;
    let ca = Authority::new("ours");
    let server = server(
        &ca,
        ClientCerts::new(ca.roots(), Vec::new()).unwrap(),
        ClientAuth::Required,
    );
    let ia5 = |text: &str| rcgen::Ia5String::try_from(text).unwrap();
    let address = SanType::IpAddress("192.0.2.7".parse().unwrap());
    let cases = [
        (
            vec![SanType::Rfc822Name(ia5("erin@clients.test"))],
            Some(VerifiedName::Email("erin@clients.test".into())),
        ),
        (
            vec![SanType::URI(ia5("spiffe://clients.test/frank"))],
            Some(VerifiedName::Uri("spiffe://clients.test/frank".into())),
        ),
        (
            vec![address.clone(), SanType::DnsName(ia5("gina.clients.test"))],
            Some(VerifiedName::Dns("gina.clients.test".into())),
        ),
        (Vec::new(), Some(VerifiedName::CommonName("Hank".into()))),
        // An alternative name of no kind a server knows, and a common
        // name: the certificate names its subject only by what the server
        // cannot use, so it has no name, not the common name.
        (vec![address], None),
    ];
    for (serial, (names, expected)) in (10u8..).zip(cases) {
        let common = if expected.is_some() { "Hank" } else { "Ivy" };
        let identity = ca.issue_alt(serial, common, names);
        let (_, s, _, from_s, _) = connect(&server, client(&ca, Some(identity)));
        assert!(
            from_s.contains(&ConnEvent::Connected),
            "{serial}: {from_s:?}"
        );
        assert_eq!(s.verified_name(), expected, "{serial}");
    }
}

#[test]
fn client_lists_must_be_signed_by_a_root_and_a_root_needs_a_list_once_any_is_given() {
    let ca = Authority::new("ours");
    let other = Authority::new("other");
    // Another authority with the same name, and a key of its own.
    let impostor = Authority::new("ours");
    let both = [ca.roots(), other.roots()].concat();
    // A list from an authority that is not a root.
    assert!(ClientCerts::new(ca.roots(), vec![other.crl(&[])]).is_err());
    // A list in a root's name whose signature is not the root's.
    assert!(ClientCerts::new(ca.roots(), vec![impostor.crl(&[])]).is_err());
    // Two roots, and a list for only one of them: every certificate of the
    // other would be refused, for want of a list to look it up in.
    assert!(ClientCerts::new(both.clone(), vec![ca.crl(&[])]).is_err());
    // A list for each, or none at all.
    assert!(ClientCerts::new(both.clone(), vec![ca.crl(&[]), other.crl(&[])]).is_ok());
    assert!(ClientCerts::new(both, Vec::new()).is_ok());
    // What was refused leaves what a server holds as it was.
    let server = server(
        &ca,
        ClientCerts::new(ca.roots(), vec![ca.crl(&[])]).unwrap(),
        ClientAuth::Required,
    );
    let alice = ca.issue(5, "Alice", &["alice.clients.test"]);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(alice)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
}

#[test]
fn a_list_past_its_next_update_is_refused_unless_stale_lists_are_allowed() {
    let ca = Authority::new("ours");
    let stale = ca.crl_until(&[5], now() - DAY);
    let fresh = ca.crl_until(&[5], now() + DAY);
    assert!(ClientCerts::new(ca.roots(), vec![stale.clone()]).is_err());
    assert!(ClientCerts::new(ca.roots(), Crls::new(vec![stale.clone()])).is_err());
    let fresh_certs = ClientCerts::new(ca.roots(), vec![fresh]).unwrap();
    let next = fresh_certs.next_update().unwrap();
    let expected = (now() + DAY).as_secs();
    assert!(next.abs_diff(expected) < 120, "{next} for {expected}");
    // Allowed, a stale list is taken, and what it names is still refused.
    let allowed = ClientCerts::new(ca.roots(), Crls::new(vec![stale]).allow_stale(true)).unwrap();
    assert!(allowed.next_update().unwrap() < now().as_secs());
    let server = server(&ca, allowed, ClientAuth::Required);
    let alice = ca.issue(5, "Alice", &["alice.clients.test"]);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(alice)));
    assert!(refused(&from_s), "{from_s:?}");
    let bob = ca.issue(6, "Bob", &["bob.clients.test"]);
    let (_, _, _, from_s, _) = connect(&server, client(&ca, Some(bob)));
    assert!(from_s.contains(&ConnEvent::Connected), "{from_s:?}");
    // No lists, no next update.
    let none = ClientCerts::new(ca.roots(), Vec::new()).unwrap();
    assert_eq!(none.next_update(), None);
}

#[test]
fn a_handshake_checked_after_a_lists_next_update_is_refused() {
    let ca = Authority::new("ours");
    let clients = Arc::new(ClientCerts::new(ca.roots(), vec![ca.crl(&[])]).unwrap());
    let verifier = clients.verifier(ClientAuth::Required);
    let (chain, _) = ca.issue(5, "Alice", &["alice.clients.test"]);
    let at = |when: Duration| UnixTime::since_unix_epoch(when);
    // Before the list's next update, the certificate is taken.
    let before = verifier.verify_client_cert(&chain[0], &[], at(since_1970(2089, 1, 1)));
    assert!(before.is_ok(), "{before:?}");
    // After it, the list says nothing, and the certificate is refused.
    let after = verifier.verify_client_cert(&chain[0], &[], at(since_1970(2091, 1, 1)));
    assert!(after.is_err(), "{after:?}");
}
