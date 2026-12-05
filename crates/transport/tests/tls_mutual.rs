//! The TLS configurations on which both ends prove who they are, tried
//! against each other in memory.

use std::sync::Arc;

use zero_rs_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use zero_rs_transport::rustls::{self, ClientConfig, ClientConnection, ConnectionCommon};
use zero_rs_transport::rustls::{HandshakeKind, ProtocolVersion, RootCertStore, ServerConfig};
use zero_rs_transport::rustls::{ServerConnection, SideData};
use zero_rs_transport::{TransportError, mutual_client_config, mutual_server_config};

/// A certificate authority of its own, as a deployment has.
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
        ];
        let cert = params.self_signed(&key).unwrap();
        Authority { cert, key }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        roots
    }

    /// A certificate for `name`, and its key.
    fn issue(&self, name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    fn server(&self, clients: &Authority) -> Arc<ServerConfig> {
        let (chain, key) = self.issue("server.test");
        mutual_server_config(chain, key, clients.roots(), Vec::new(), &[b"zr-test"]).unwrap()
    }

    fn client(&self, servers: &Authority) -> Arc<ClientConfig> {
        let (chain, key) = self.issue("client.test");
        mutual_client_config(servers.roots(), Vec::new(), chain, key, &[b"zr-test"]).unwrap()
    }
}

/// Moves what `from` has to send into `to`, and has `to` take it.
fn pump<A: SideData, B: SideData>(
    from: &mut ConnectionCommon<A>,
    to: &mut ConnectionCommon<B>,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

/// Which end of a handshake gave up, and why.
#[derive(Debug)]
enum Failed {
    Client(rustls::Error),
    Server(rustls::Error),
}

/// Runs a handshake between a client and a server, in memory, until
/// neither has more to send.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection), Failed> {
    let name = ServerName::try_from("server.test").unwrap();
    let mut c = ClientConnection::new(client, name).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..8 {
        pump(&mut c, &mut s).map_err(Failed::Server)?;
        pump(&mut s, &mut c).map_err(Failed::Client)?;
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    Ok((c, s))
}

#[test]
fn a_server_takes_a_client_whose_certificate_its_authority_issued() {
    let ours = Authority::new("ours");
    let server = ours.server(&ours);
    let client = ours.client(&ours);
    let (c, s) = handshake(client.clone(), server.clone()).unwrap();
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(s.alpn_protocol(), Some(&b"zr-test"[..]));
    let presented = s.peer_certificates().unwrap();
    assert_eq!(presented.len(), 1);
    assert_eq!(c.peer_certificates().unwrap().len(), 1);
    // A second connection proves both ends again in full.
    let (c, s) = handshake(client, server).unwrap();
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn a_server_refuses_a_client_with_no_certificate_or_one_from_another_authority() {
    let ours = Authority::new("ours");
    let theirs = Authority::new("theirs");
    let server = ours.server(&ours);
    // A client that has no certificate to give.
    let mut anonymous =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ours.roots())
            .with_no_client_auth();
    anonymous.alpn_protocols = vec![b"zr-test".to_vec()];
    match handshake(Arc::new(anonymous), server.clone()) {
        Err(Failed::Server(rustls::Error::NoCertificatesPresented)) => {}
        other => panic!("a client with no certificate got {other:?}"),
    }
    // A client whose certificate another authority issued.
    match handshake(theirs.client(&ours), server) {
        Err(Failed::Server(rustls::Error::InvalidCertificate(_))) => {}
        other => panic!("a client from another authority got {other:?}"),
    }
}

#[test]
fn a_client_refuses_a_server_its_authority_did_not_issue() {
    let ours = Authority::new("ours");
    let theirs = Authority::new("theirs");
    match handshake(ours.client(&ours), theirs.server(&ours)) {
        Err(Failed::Client(rustls::Error::InvalidCertificate(_))) => {}
        other => panic!("a server from another authority got {other:?}"),
    }
}

#[test]
fn a_mutual_configuration_needs_an_authority_and_a_usable_key() {
    let ours = Authority::new("ours");
    let (chain, key) = ours.issue("server.test");
    let err = mutual_server_config(
        chain.clone(),
        key.clone_key(),
        RootCertStore::empty(),
        Vec::new(),
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, TransportError::Config(_)), "{err:?}");
    let bad = PrivateKeyDer::Pkcs8(vec![1u8, 2, 3].into());
    let err = mutual_server_config(
        chain.clone(),
        bad.clone_key(),
        ours.roots(),
        Vec::new(),
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, TransportError::Config(_)), "{err:?}");
    let err = mutual_client_config(ours.roots(), Vec::new(), chain, bad, &[]).unwrap_err();
    assert!(matches!(err, TransportError::Config(_)), "{err:?}");
    // Neither side offers to resume or to send early data.
    let client = ours.client(&ours);
    assert!(!client.enable_early_data);
    let server = ours.server(&ours);
    assert_eq!(server.send_tls13_tickets, 0);
    assert_eq!(server.max_early_data_size, 0);
}
