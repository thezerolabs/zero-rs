//! The TLS configurations take the provider the application chose.
//!
//! Installing rustls's default provider changes the whole process, so this
//! binary holds a single test.

use std::sync::Arc;

use zero_rs_transport::rustls::crypto::CryptoProvider;
use zero_rs_transport::rustls::pki_types::ServerName;
use zero_rs_transport::rustls::{self, CipherSuite, ClientConnection, ConnectionCommon};
use zero_rs_transport::rustls::{RootCertStore, ServerConnection};
use zero_rs_transport::{client_config, insecure_client_config, server_config};

mod common;

/// Moves what `from` has to send into `to`.
fn pump(from: &mut ConnectionCommon<impl Sized>, to: &mut ConnectionCommon<impl Sized>) {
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

#[test]
fn the_configurations_use_the_provider_the_application_installed() {
    // aws-lc-rs's provider with ChaCha20-Poly1305 alone, a suite the
    // defaults never pick over AES-GCM.
    let mut chosen = rustls::crypto::aws_lc_rs::default_provider();
    chosen
        .cipher_suites
        .retain(|suite| suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    assert_eq!(chosen.cipher_suites.len(), 1);
    chosen.install_default().unwrap();
    let installed = CryptoProvider::get_default().unwrap();

    let (chain, key) = common::identity();
    let mut roots = RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let server = server_config(chain, key, &[b"zr"], false).unwrap();
    let trusting = client_config(roots, &[b"zr"]);
    let insecure = insecure_client_config(&[b"zr"]);
    for (name, provider) in [
        ("server_config", server.crypto_provider()),
        ("client_config", trusting.crypto_provider()),
        ("insecure_client_config", insecure.crypto_provider()),
    ] {
        assert!(
            Arc::ptr_eq(provider, installed),
            "{name} does not use the provider the application installed"
        );
    }

    // Each client completes a handshake on the one suite the provider has.
    for client in [trusting, insecure] {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(client, name).unwrap();
        let mut server = ServerConnection::new(server.clone()).unwrap();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            pump(&mut client, &mut server);
            pump(&mut server, &mut client);
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        for side in [
            client.negotiated_cipher_suite(),
            server.negotiated_cipher_suite(),
        ] {
            assert_eq!(
                side.map(|suite| suite.suite()),
                Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
            );
        }
    }
}
