//! Connecting again over TLS, across a restart of the server.
//!
//! Built as the tests of connecting again over plain TCP are: a server on
//! logs that outlive it, behind a proxy that can hold what passes, cut the
//! connections and point new ones at the server started again. The proxy
//! passes the bytes on without reading them, as it must under TLS.

#![cfg(feature = "tls")]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use common::{KEEPALIVE, Live, PATIENCE, PONG_WAIT, Pass, Proxy, logs, number, until, within};
use zero_rs_client::rustls::RootCertStore;
use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zero_rs_client::{Client, IdemKey, Outbound, Reply};
use zr_server::TlsSettings;
use zr_testkit::MemLog;

/// A certificate authority made for one test.
struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new() -> Authority {
        // Each has a name of its own, so that one is not taken for another.
        static MADE: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "reconnect authority {}",
            MADE.fetch_add(1, Ordering::Relaxed)
        );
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

    /// The authority as the roots a client trusts.
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        roots
    }

    /// A certificate for `localhost` that the authority has signed, and its
    /// key, as a server is given them to present. Each server started gets
    /// one of its own.
    fn settings(&self) -> TlsSettings {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let cert_chain: Vec<CertificateDer<'static>> = vec![cert.der().clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsSettings::new(cert_chain, key)
    }
}

/// A server of the native protocol over TLS on kept logs, behind a proxy,
/// and a client through the proxy that trusts the server's authority, with
/// the keepalive interval and the wait for the server of the plain tests,
/// and that connects again when it has lost its connection.
fn restartable(authority: &Authority) -> (Vec<MemLog>, Live, Proxy, Client) {
    let logs = logs();
    let live = Live::serving(&logs, Some(authority.settings()), |_| {});
    let proxy = Proxy::opaque(live.addr());
    let mut client = Client::connect_tls(proxy.addr(), "localhost", authority.roots())
        .expect("connecting over TLS through the proxy");
    client.set_keepalive(Some(KEEPALIVE)).unwrap();
    client.set_pong_wait(Some(PONG_WAIT)).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    (logs, live, proxy, client)
}

/// Cuts every connection the proxy has made, stops the server and starts it
/// again over TLS on the same logs, and lets new connections through to it.
fn restart(authority: &Authority, logs: &[MemLog], live: Live, proxy: &Proxy) -> Live {
    proxy.cut();
    live.stop();
    let live = Live::serving(logs, Some(authority.settings()), |_| {});
    proxy.point_at(live.addr());
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.hold_new(false);
    live
}

#[test]
fn over_tls_a_command_with_an_idempotency_key_is_carried_out_once_across_a_restart_and_answered() {
    let authority = Authority::new();
    let (logs, live, proxy, mut client) = restartable(&authority);
    // The answer is held, and a new connection waits until the server is
    // back.
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let reply = client.command_idem("deposit", "alice", "5", IdemKey(7));
        (client, reply)
    });
    until("the server has carried out the command", || {
        live.balance("alice") == 5
    });
    let live = restart(&authority, &logs, live, &proxy);

    // The client has dialled again, with TLS, and sent the command again:
    // the server answers it as it did the first time, and has carried it
    // out once.
    let (mut client, reply) = within(move || call.join().unwrap());
    let reply = reply.unwrap();
    assert!(
        matches!(&reply, Reply::Accepted { body, .. } if number(body) == 5),
        "{reply:?}"
    );
    assert_eq!(live.balance("alice"), 5);
    assert_eq!(proxy.accepted(), 2);
    let reply = client.query("balance", "alice", "").unwrap();
    assert!(
        matches!(&reply, Reply::Answer { body, .. } if number(body) == 5),
        "{reply:?}"
    );
    drop(client);
    live.stop();
}

#[test]
fn over_tls_a_subscription_resumes_after_the_last_push_it_had_across_a_restart() {
    let authority = Authority::new();
    let (logs, live, proxy, mut client) = restartable(&authority);
    let (sub, reply) = client.subscribe("frank").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    let pushed = |pushed: &Outbound, amount: u64| {
        let said = format!("deposited {amount}");
        pushed.request == sub
            && matches!(&pushed.reply, Reply::Push { body, .. } if body.as_ref() == said.as_bytes())
    };
    for amount in 1..=2 {
        live.deposit("frank", amount);
        let got = client.recv().unwrap();
        assert!(pushed(&got, amount), "{got:?}");
    }

    // Published while the client is away, and after it is back.
    proxy.hold_new(true);
    proxy.cut();
    live.stop();
    let live = Live::serving(&logs, Some(authority.settings()), |_| {});
    live.deposit("frank", 3);
    proxy.point_at(live.addr());
    proxy.hold_new(false);

    let (mut client, resumed) = within(move || {
        let resumed = client.recv();
        (client, resumed)
    });
    let resumed = resumed.unwrap();
    match resumed.reply {
        zero_rs_client::Reply::Subscribed { mark } => {
            assert_eq!(
                mark.place,
                zero_rs_client::Place::index(
                    zero_rs_client::Position {
                        partition: 0,
                        lsn: zero_rs_client::Lsn(2),
                    },
                    0,
                ),
                "{resumed:?}"
            );
            assert!(mark.run.is_some(), "{resumed:?}");
        }
        other => panic!("expected Subscribed, got {other:?}"),
    }
    let first = client.recv();
    live.deposit("frank", 4);
    let second = client.recv();
    for (amount, got) in [(3, first), (4, second)] {
        let got = got.unwrap();
        assert!(pushed(&got, amount), "{got:?}");
    }
    assert_eq!(client.waiting(), 0);
    drop(client);
    live.stop();
}
