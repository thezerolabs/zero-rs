//! What a TLS link carries costs no more allocations where the server
//! asked for the client's certificate and checked it against roots and a
//! revocation list than where it asked for none: the check is made once,
//! in the handshake.
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only.

mod common;

use std::sync::Arc;

use common::{Wire, events};
use zero_rs_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zero_rs_transport::rustls;
use zero_rs_transport::{
    ByteLink, CertTable, ClientAuth, ClientCerts, ServerCerts, TlsClientLink, TlsLink,
    server_config_from,
};
use zr_base::alloc::Counting;
use zr_gateway::{ConnEvent, ConnInfo, Connection, Read, StreamId};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Sends `message` from `from` to `to`, and reads it there.
fn send(from: &mut dyn ByteLink, to: &mut dyn ByteLink, wire: &mut Wire, message: &[u8]) {
    let mut buf = [0u8; 64];
    assert_eq!(
        from.write(StreamId::SINGLE, message).unwrap(),
        message.len()
    );
    wire.run(from, to);
    while to.poll_event().is_some() {}
    assert_eq!(
        to.read(StreamId::SINGLE, &mut buf).unwrap(),
        Read::Data(message.len())
    );
}

/// The allocations of `rounds` messages each way over `client` and
/// `server`, after as many to warm them.
fn count(client: &mut TlsClientLink, server: &mut TlsLink, wire: &mut Wire, rounds: usize) -> u64 {
    let message = [7u8; 48];
    for _ in 0..rounds {
        send(client, server, wire, &message);
        send(server, client, wire, &message);
    }
    ALLOCATOR.start_here();
    for _ in 0..rounds {
        send(client, server, wire, &message);
        send(server, client, wire, &message);
    }
    ALLOCATOR.stop()
}

#[test]
fn messages_over_a_link_whose_client_certificate_was_checked_allocate_as_over_one_with_none() {
    const ROUNDS: usize = 2_000;
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca = params.self_signed(&key).unwrap();
    let issue = |name: &str| -> Pair {
        let own = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&own, &ca, &key).unwrap();
        let own = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own.serialize_der()));
        (vec![cert.der().clone()], own)
    };
    let crl = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(2090, 1, 1),
        crl_number: rcgen::SerialNumber::from_slice(&[1]),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &key)
    .unwrap();
    let (chain, own) = issue("localhost");
    let certs = Arc::new(ServerCerts::new(CertTable::new(chain, own).unwrap()));
    let clients =
        Arc::new(ClientCerts::new(vec![ca.der().clone()], vec![crl.der().clone()]).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let client = |identity: Option<Pair>| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone());
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"zr".to_vec()];
        Arc::new(config)
    };

    let mut counts = Vec::new();
    for asks in [true, false] {
        let verifier = asks.then(|| clients.verifier(ClientAuth::Required));
        let server = server_config_from(certs.clone(), verifier, &[b"zr"], false).unwrap();
        let identity = asks.then(|| issue("alice.clients.test"));
        let mut c = TlsClientLink::new(client(identity), "localhost", ConnInfo::memory(1)).unwrap();
        let mut s = TlsLink::new(server, ConnInfo::memory(2)).unwrap();
        let mut wire = Wire::new();
        wire.run(&mut c, &mut s);
        assert!(events(&mut s).contains(&ConnEvent::Connected));
        assert!(events(&mut c).contains(&ConnEvent::Connected));
        assert_eq!(s.verified_name().is_some(), asks);
        counts.push(count(&mut c, &mut s, &mut wire, ROUNDS));
    }
    // One check, in the one handshake that sent a certificate.
    assert_eq!(clients.lookups(), 1);
    assert_eq!(
        counts[0], counts[1],
        "allocations for {ROUNDS} messages each way, with a client certificate and without"
    );
}
