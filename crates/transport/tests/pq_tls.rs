//! Integration tests for hybrid post-quantum TLS 1.3 (`X25519MLKEM768`),
//! 256-bit symmetric PSK session resumption, and Dual-CA + leaf certificate
//! hot-reload over in-memory links.

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;

use common::{Wire, events, identity, read_available};
use zero_rs_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zero_rs_transport::rustls::server::ProducesTickets;
use zero_rs_transport::rustls::{self, CipherSuite, NamedGroup, ProtocolVersion};
use zero_rs_transport::{
    Aes256GcmTicketer, ByteLink, CertTable, ClientAuth, ClientCerts, ClientIdentity, Crls,
    DEFAULT_CLIENT_SESSION_CACHE_SIZE, DEFAULT_TICKET_LIFETIME_SECS, QuicConfig, QuicEndpoint,
    ServerCerts, ServerRoots, TlsClientLink, TlsLink, TlsProfile, TlsSessionResumptionConfig,
    TransportError, client_config, client_config_with_resumption, client_session_cache,
    fast_resumption_client_config, mutual_client_config_from, server_config, server_config_from,
    server_config_from_with_resumption, server_config_with_resumption,
    server_config_with_resumption_clock,
};
use zr_base::{OsEntropy, SimRng};
use zr_gateway::{CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamId, VerifiedName};
use zr_io::SimClock;

const S: StreamId = StreamId::SINGLE;
const ALPN: &[&[u8]] = &[b"zr"];

type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new(name: &str) -> Authority {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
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

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue(&self, serial: u8, common: &str, dns_names: &[&str]) -> Pair {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let names: Vec<String> = dns_names.iter().map(|name| (*name).to_string()).collect();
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
}

fn clone_pair(pair: &Pair) -> Pair {
    (pair.0.clone(), pair.1.clone_key())
}

fn connect(
    server: &Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> (TlsClientLink, TlsLink, Vec<ConnEvent>, Vec<ConnEvent>, Wire) {
    let mut c = TlsClientLink::new(client.clone(), "localhost", ConnInfo::memory(1)).unwrap();
    let mut s = TlsLink::new(server.clone(), ConnInfo::memory(2)).unwrap();
    let mut wire = Wire::new();
    wire.run(&mut c, &mut s);
    let from_c = events(&mut c);
    let from_s = events(&mut s);
    (c, s, from_c, from_s, wire)
}

fn refused(ev: &[ConnEvent]) -> bool {
    ev.iter().any(|event| {
        matches!(
            event,
            ConnEvent::Closed {
                reason: CloseReason::Failed(_) | CloseReason::Peer { .. }
            }
        )
    })
}

fn send_and_expect(from: &mut dyn ByteLink, to: &mut dyn ByteLink, wire: &mut Wire, msg: &[u8]) {
    assert_eq!(from.write(S, msg), Ok(msg.len()));
    wire.run(from, to);
    let _ = events(to);
    let (got, state) = read_available(to, S);
    assert_eq!(got, msg);
    assert_eq!(state, Ok(Read::Blocked));
}

fn exchange_pair(c: &mut TlsClientLink, s: &mut TlsLink, wire: &mut Wire, tag: &str) {
    let req = format!("ping-{tag}");
    let rep = format!("pong-{tag}");
    send_and_expect(c, s, wire, req.as_bytes());
    send_and_expect(s, c, wire, rep.as_bytes());
}

#[test]
fn default_and_hybrid_pq_configs_negotiate_x25519mlkem768_and_aes256_gcm() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();

    // Default builders prioritize X25519MLKEM768 + TLS13_AES_256_GCM_SHA384.
    let srv = server_config(chain.clone(), key.clone_key(), ALPN, false).unwrap();
    let cli = client_config(roots.clone(), ALPN);
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&srv, &cli);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(!c.is_resumed() && !s.is_resumed());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        s.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        c.negotiated_cipher_suite(),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(
        s.negotiated_cipher_suite(),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    exchange_pair(&mut c, &mut s, &mut wire, "default");

    // Explicit HybridPq256 restricts cipher suites to 256-bit AEADs and still
    // negotiates X25519MLKEM768 on fresh handshakes.
    let entropy = SimRng::new(0x0310_0100);
    let resumption = TlsSessionResumptionConfig::default();
    let srv_pq256 = server_config_with_resumption(
        chain,
        key,
        ALPN,
        TlsProfile::HybridPq256,
        &resumption,
        &entropy,
    )
    .unwrap();
    assert_eq!(srv_pq256.crypto_provider().cipher_suites.len(), 2);
    let store = client_session_cache(DEFAULT_CLIENT_SESSION_CACHE_SIZE);
    let cli_pq256 =
        client_config_with_resumption(roots.clone(), ALPN, TlsProfile::HybridPq256, store, false)
            .unwrap();
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&srv_pq256, &cli_pq256);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(
        c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        s.negotiated_cipher_suite(),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    exchange_pair(&mut c, &mut s, &mut wire, "pq256");

    // A classical client falls back cleanly to X25519 against the PQ server.
    let cli_classical = client_config_with_resumption(
        roots,
        ALPN,
        TlsProfile::Classical,
        client_session_cache(16),
        false,
    )
    .unwrap();
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&srv_pq256, &cli_classical);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(c.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    assert_eq!(s.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    exchange_pair(&mut c, &mut s, &mut wire, "classical-fallback");
}

/// The `fast_resume` configuration only resumes. Against a server that
/// cannot open the stored tickets (here a second server with another ticket
/// key, as after a restart), it refuses the full handshake it would
/// otherwise make on X25519 alone, and it stores no ticket from that server,
/// so the next attempts are refused too until `initial_pq` connects again.
#[test]
fn fast_resume_refuses_a_full_handshake_and_stores_no_classical_ticket() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let resumption = TlsSessionResumptionConfig::default();
    let server = |seed| {
        server_config_with_resumption(
            chain.clone(),
            key.clone_key(),
            ALPN,
            TlsProfile::HybridPq256,
            &resumption,
            &SimRng::new(seed),
        )
        .unwrap()
    };
    let server_a = server(0x0310_0a0a);
    let server_b = server(0x0310_0b0b);

    let store = client_session_cache(16);
    let (initial_pq, fast_resume) =
        fast_resumption_client_config(roots, ALPN, store, false).unwrap();

    // Fill the store from server A.
    let (c, _, from_c, _, _) = connect(&server_a, &initial_pq);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert!(!c.is_resumed());

    // Server B cannot open A's tickets. Every fast attempt is refused, none
    // comes up on X25519 alone, and none leaves a ticket from B behind:
    // the two tickets from A are used up, and the attempt after them offers
    // none.
    for attempt in 0..3 {
        let (c, s, from_c, from_s, _) = connect(&server_b, &fast_resume);
        assert!(
            !from_c.contains(&ConnEvent::Connected) && refused(&from_c),
            "attempt {attempt}: fast_resume must refuse a full handshake, got {from_c:?}"
        );
        assert!(!from_s.contains(&ConnEvent::Connected), "attempt {attempt}");
        assert!(!c.is_resumed() && !s.is_resumed(), "attempt {attempt}");
    }

    // initial_pq connects to B with ML-KEM, and fast_resume resumes after it.
    let (c, s, from_c, _, _) = connect(&server_b, &initial_pq);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert!(!c.is_resumed() && !s.is_resumed());
    assert_eq!(
        c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&server_b, &fast_resume);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(c.is_resumed() && s.is_resumed());
    assert_eq!(c.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    exchange_pair(&mut c, &mut s, &mut wire, "fast-after-pq");

    // QUIC cannot refuse a full handshake on fast_resume, so it refuses the
    // configuration itself.
    let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [1; 32]).unwrap();
    let peer = "127.0.0.1:4433".parse().unwrap();
    match endpoint.connect(0, fast_resume, peer, "localhost") {
        Err(TransportError::Config(why)) => assert!(why.contains("fast-resume"), "{why}"),
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("QUIC must refuse the fast_resume configuration"),
    }
}

#[test]
fn psk_session_resumption_skips_mlkem_on_reconnect_with_256bit_tickets() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();

    let entropy = SimRng::new(0x0310_cafe);
    let resumption = TlsSessionResumptionConfig::default();
    let server = server_config_with_resumption(
        chain.clone(),
        key.clone_key(),
        ALPN,
        TlsProfile::HybridPq256,
        &resumption,
        &entropy,
    )
    .unwrap();

    let store = client_session_cache(DEFAULT_CLIENT_SESSION_CACHE_SIZE);
    let (pq_client, fast_resume_client) =
        fast_resumption_client_config(roots.clone(), ALPN, store, false).unwrap();

    // 1. Fresh handshake establishes X25519MLKEM768 + 256-bit AEAD and issues
    //    stateless AES-256-GCM tickets into the shared client session store.
    let (mut c1, mut s1, from_c, from_s, mut wire1) = connect(&server, &pq_client);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(!c1.is_resumed() && !s1.is_resumed());
    assert_eq!(
        c1.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        s1.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        c1.negotiated_cipher_suite(),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    exchange_pair(&mut c1, &mut s1, &mut wire1, "initial");

    // 2. Reconnect with fast_resumption_client_config: resumes using the
    //    256-bit symmetric PSK while skipping ML-KEM key exchange (X25519).
    let (mut c2, mut s2, from_c, from_s, mut wire2) = connect(&server, &fast_resume_client);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(c2.is_resumed(), "client should resume via PSK ticket");
    assert!(s2.is_resumed(), "server should accept AES-256-GCM ticket");
    assert_eq!(c2.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(c2.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    assert_eq!(s2.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    assert_eq!(
        c2.negotiated_cipher_suite(),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    exchange_pair(&mut c2, &mut s2, &mut wire2, "fast-resume-1");

    // 3. Reconnect storm: repeated fast resumptions keep resuming over X25519.
    for round in 0..4 {
        let (mut cr, mut sr, from_c, from_s, mut wire) = connect(&server, &fast_resume_client);
        assert_eq!(from_c, vec![ConnEvent::Connected]);
        assert_eq!(from_s, vec![ConnEvent::Connected]);
        assert!(cr.is_resumed() && sr.is_resumed(), "round {round}");
        assert_eq!(cr.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
        exchange_pair(&mut cr, &mut sr, &mut wire, &format!("burst-{round}"));
    }

    // 4. Reconnecting with the full PQ client config also resumes cleanly.
    let (mut c3, mut s3, from_c, from_s, mut wire3) = connect(&server, &pq_client);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(c3.is_resumed() && s3.is_resumed());
    exchange_pair(&mut c3, &mut s3, &mut wire3, "pq-resume");

    // 5. server_config_from_with_resumption supports hot-reloadable certs with
    //    resumption when no client verifier is attached, and disables
    //    resumption when client authentication is active.
    let certs = Arc::new(ServerCerts::new(CertTable::new(chain, key).unwrap()));
    let reloadable = server_config_from_with_resumption(
        certs.clone(),
        None,
        ALPN,
        TlsProfile::HybridPq256,
        &resumption,
        &SimRng::new(0x0310_0202),
    )
    .unwrap();
    let reload_store = client_session_cache(16);
    let (reload_cli, reload_fast) =
        fast_resumption_client_config(roots, ALPN, reload_store, false).unwrap();
    let (c_a, s_a, _, _, _) = connect(&reloadable, &reload_cli);
    assert!(!c_a.is_resumed() && !s_a.is_resumed());
    assert_eq!(
        c_a.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    let (c_b, s_b, _, _, _) = connect(&reloadable, &reload_fast);
    assert!(c_b.is_resumed() && s_b.is_resumed());
    assert_eq!(
        c_b.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519)
    );

    let ca = Authority::new("mtls-no-resume");
    let client_certs = Arc::new(ClientCerts::new(vec![ca.der()], Crls::default()).unwrap());
    let mtls_srv = server_config_from_with_resumption(
        certs,
        Some(client_certs.verifier(ClientAuth::Required)),
        ALPN,
        TlsProfile::HybridPq256,
        &resumption,
        &SimRng::new(0x0310_0203),
    )
    .unwrap();
    assert_eq!(mtls_srv.send_tls13_tickets, 0);
    assert_eq!(mtls_srv.max_early_data_size, 0);
}

#[test]
fn aes256_gcm_ticketer_supports_deterministic_seeding_rotation_and_tamper_rejection() {
    let t_a =
        Aes256GcmTicketer::new(DEFAULT_TICKET_LIFETIME_SECS, &SimRng::new(0x71c4_0001)).unwrap();
    let t_b =
        Aes256GcmTicketer::new(DEFAULT_TICKET_LIFETIME_SECS, &SimRng::new(0x71c4_0001)).unwrap();
    let t_c =
        Aes256GcmTicketer::new(DEFAULT_TICKET_LIFETIME_SECS, &SimRng::new(0x71c4_0002)).unwrap();

    assert!(t_a.enabled());
    assert_eq!(t_a.lifetime(), DEFAULT_TICKET_LIFETIME_SECS);
    assert_eq!(t_a.lifetime_secs(), DEFAULT_TICKET_LIFETIME_SECS);

    let plain = b"tls13-session-ticket-payload-with-256bit-psk";
    let ct_a = t_a.encrypt(plain).unwrap();
    let ct_b = t_b.encrypt(plain).unwrap();
    let ct_c = t_c.encrypt(plain).unwrap();
    assert_eq!(ct_a, ct_b);
    assert_ne!(ct_a, ct_c);
    assert_eq!(t_a.decrypt(&ct_a).as_deref(), Some(plain.as_slice()));
    assert_eq!(t_c.decrypt(&ct_a), None);

    // Nonces advance monotonically so two encryptions of the same plaintext
    // never produce identical ciphertexts.
    let ct_a2 = t_a.encrypt(plain).unwrap();
    assert_ne!(ct_a, ct_a2);
    assert_eq!(t_a.decrypt(&ct_a2).as_deref(), Some(plain.as_slice()));

    // Rotate once: tickets from the previous key continue to decrypt while new
    // tickets are sealed under the rotated key.
    t_a.rotate(&SimRng::new(0x71c4_0010)).unwrap();
    let ct_rotated = t_a.encrypt(plain).unwrap();
    assert_ne!(&ct_rotated[1..9], &ct_a[1..9]);
    assert_eq!(t_a.decrypt(&ct_a).as_deref(), Some(plain.as_slice()));
    assert_eq!(t_a.decrypt(&ct_rotated).as_deref(), Some(plain.as_slice()));

    // Rotate a second time: the two-generations-old key is retired.
    t_a.rotate(&SimRng::new(0x71c4_0020)).unwrap();
    assert_eq!(t_a.decrypt(&ct_a), None);
    assert_eq!(t_a.decrypt(&ct_rotated).as_deref(), Some(plain.as_slice()));

    // Tampering in header, ciphertext, tag, or length is rejected.
    for pos in [0, 1, 9, 21, ct_rotated.len() - 1] {
        let mut bad = ct_rotated.clone();
        bad[pos] ^= 0x80;
        assert_eq!(t_a.decrypt(&bad), None, "tampered byte at {pos}");
    }
    assert_eq!(t_a.decrypt(&ct_rotated[..10]), None);
    let mut oversized = ct_rotated.clone();
    oversized.push(0);
    assert_eq!(t_a.decrypt(&oversized), None);

    // Live TLS 1.3 handshake resumption continues seamlessly across ticketer
    // key rotation.
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let ticketer =
        Arc::new(Aes256GcmTicketer::new(DEFAULT_TICKET_LIFETIME_SECS, &OsEntropy::new()).unwrap());
    let base = server_config_with_resumption(
        chain,
        key,
        ALPN,
        TlsProfile::HybridPq256,
        &TlsSessionResumptionConfig::default(),
        &OsEntropy::new(),
    )
    .unwrap();
    let mut rotated_cfg = (*base).clone();
    rotated_cfg.ticketer = ticketer.clone();
    let server = Arc::new(rotated_cfg);

    let store = client_session_cache(16);
    let (pq_cli, fast_cli) = fast_resumption_client_config(roots, ALPN, store, false).unwrap();

    let (c1, s1, _, _, _) = connect(&server, &pq_cli);
    assert!(!c1.is_resumed() && !s1.is_resumed());
    ticketer.rotate(&OsEntropy::new()).unwrap();
    let (mut c2, mut s2, from_c, from_s, mut wire2) = connect(&server, &fast_cli);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(c2.is_resumed() && s2.is_resumed());
    assert_eq!(c2.negotiated_key_exchange_group(), Some(NamedGroup::X25519));
    exchange_pair(&mut c2, &mut s2, &mut wire2, "post-ticketer-rotate");
}

/// The server's ticket keys roll on its clock: a ticket resumes for half its
/// lifetime at least and never past twice its lifetime, without anyone
/// touching the ticketer. Only the server's clock moves; the client's real
/// clock stays well inside the lifetime, so the client keeps offering its
/// tickets and the server alone decides.
#[test]
fn stateless_tickets_stop_resuming_once_their_key_has_rolled_away() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();

    const LIFETIME: u32 = 3600;
    const SECOND: u64 = 1_000_000_000;
    let clock = SimClock::new(0);
    let resumption = TlsSessionResumptionConfig {
        ticket_lifetime_secs: LIFETIME,
        ..TlsSessionResumptionConfig::default()
    };
    let server = server_config_with_resumption_clock(
        chain,
        key,
        ALPN,
        TlsProfile::HybridPq256,
        &resumption,
        Arc::new(SimRng::new(0x71c4_0300)),
        Arc::new(clock.clone()),
    )
    .unwrap();

    // Two clients, each with its own store, take their tickets at t0. The
    // second store is not used again until the last step, so the ticket it
    // offers there is one issued at t0.
    let client = |store| {
        client_config_with_resumption(roots.clone(), ALPN, TlsProfile::HybridPq256, store, false)
            .unwrap()
    };
    let early = client(client_session_cache(16));
    let late = client(client_session_cache(16));
    for config in [&early, &late] {
        let (c, s, from_c, _, _) = connect(&server, config);
        assert_eq!(from_c, vec![ConnEvent::Connected]);
        assert!(!c.is_resumed() && !s.is_resumed());
    }

    // Half a lifetime on, the ticket from t0 still resumes.
    clock.advance(u64::from(LIFETIME) / 2 * SECOND);
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&server, &early);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(
        c.is_resumed() && s.is_resumed(),
        "a ticket half a lifetime old must resume"
    );
    exchange_pair(&mut c, &mut s, &mut wire, "half-lifetime");

    // Past twice the lifetime, the key that sealed it is gone: the server
    // answers the same kind of ticket with a full handshake.
    clock.advance(u64::from(LIFETIME) * 3 / 2 * SECOND + SECOND);
    let (mut c, mut s, from_c, from_s, mut wire) = connect(&server, &late);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert!(
        !c.is_resumed() && !s.is_resumed(),
        "a ticket older than twice its lifetime must not resume"
    );
    assert_eq!(
        c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    exchange_pair(&mut c, &mut s, &mut wire, "full-after-roll");
}

/// A ticketer on a clock: keys roll every half lifetime, a ticket is
/// accepted for as long as the key that sealed it is less than a lifetime
/// old, and a jump of two periods or more retires both keys at once.
#[test]
fn aes256_gcm_ticketer_rolls_its_keys_on_its_clock() {
    const LIFETIME: u32 = 100;
    const SECOND: u64 = 1_000_000_000;
    let clock = SimClock::new(0);
    let ticketer = Aes256GcmTicketer::with_clock(
        LIFETIME,
        Arc::new(SimRng::new(0x71c4_0400)),
        Arc::new(clock.clone()),
    )
    .unwrap();
    assert_eq!(ticketer.lifetime(), LIFETIME);
    let plain = b"tls13-session-ticket-payload";

    let at_0 = ticketer.encrypt(plain).unwrap();
    clock.advance_to(49 * SECOND);
    let at_49 = ticketer.encrypt(plain).unwrap();
    assert_eq!(&at_0[1..9], &at_49[1..9], "no roll inside the first half");

    // The roll at half the lifetime: new tickets get a new key, the old key
    // still opens its tickets.
    clock.advance_to(50 * SECOND);
    let at_50 = ticketer.encrypt(plain).unwrap();
    assert_ne!(&at_0[1..9], &at_50[1..9]);
    assert_eq!(ticketer.decrypt(&at_0).as_deref(), Some(plain.as_slice()));
    clock.advance_to(99 * SECOND);
    assert_eq!(ticketer.decrypt(&at_0).as_deref(), Some(plain.as_slice()));
    assert_eq!(ticketer.decrypt(&at_49).as_deref(), Some(plain.as_slice()));

    // A lifetime after its key was made, a ticket no longer opens, even
    // before the next roll is triggered.
    clock.advance_to(100 * SECOND);
    assert_eq!(ticketer.decrypt(&at_0), None);
    assert_eq!(ticketer.decrypt(&at_49), None);
    assert_eq!(ticketer.decrypt(&at_50).as_deref(), Some(plain.as_slice()));

    // Two periods with no traffic: both keys go at once.
    clock.advance_to(260 * SECOND);
    assert_eq!(ticketer.decrypt(&at_50), None);
    let at_260 = ticketer.encrypt(plain).unwrap();
    assert_eq!(ticketer.decrypt(&at_260).as_deref(), Some(plain.as_slice()));
    assert_eq!(ticketer.decrypt(&at_50), None);
}

#[test]
fn dual_ca_and_leaf_cert_hot_reload_preserves_live_mtls_connections() {
    let ca_current = Authority::new("cluster-ca-current");
    let ca_next = Authority::new("cluster-ca-next");

    let srv_v1 = ca_current.issue(1, "server-v1", &["localhost"]);
    let srv_v2 = ca_next.issue(2, "server-v2", &["localhost"]);
    let cli_v1 = ca_current.issue(10, "client-v1", &["client-v1.peer.test"]);
    let cli_v2 = ca_next.issue(11, "client-v2", &["client-v2.peer.test"]);

    // Server hot-reload handles: ServerCerts (leaf) + ClientCerts (CA trust).
    let (s1_chain, s1_key) = clone_pair(&srv_v1);
    let server_certs = Arc::new(ServerCerts::new(CertTable::new(s1_chain, s1_key).unwrap()));
    let client_certs = Arc::new(ClientCerts::new(vec![ca_current.der()], Crls::default()).unwrap());
    let server_cfg = server_config_from(
        server_certs.clone(),
        Some(client_certs.verifier(ClientAuth::Required)),
        ALPN,
        false,
    )
    .unwrap();

    // Client hot-reload handles: ServerRoots (CA trust) + ClientIdentity (leaf).
    let server_roots = Arc::new(ServerRoots::new(vec![ca_current.der()], Crls::default()).unwrap());
    let (c1_chain, c1_key) = clone_pair(&cli_v1);
    let client_identity = Arc::new(ClientIdentity::new(c1_chain, c1_key).unwrap());
    let client_cfg =
        mutual_client_config_from(server_roots.clone(), client_identity.clone(), ALPN).unwrap();

    // Phase 1: Establish a long-lived mTLS connection under ca_current.
    let (mut live_c, mut live_s, from_c, from_s, mut live_wire) = connect(&server_cfg, &client_cfg);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(live_c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        live_c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        live_s.verified_name(),
        Some(VerifiedName::Dns("client-v1.peer.test".into()))
    );
    exchange_pair(&mut live_c, &mut live_s, &mut live_wire, "phase-1");

    // Phase 2: Dual-CA window [ca_current, ca_next] on both sides, then
    // rotate server leaf to ca_next while client still presents ca_current.
    client_certs
        .replace(ClientCerts::dual_ca(ca_current.der(), ca_next.der(), Crls::default()).unwrap());
    server_roots
        .replace(ServerRoots::dual_ca(ca_current.der(), ca_next.der(), Crls::default()).unwrap());
    assert_eq!(client_certs.generation(), 1);
    assert_eq!(server_roots.generation(), 1);

    let (s2_chain, s2_key) = clone_pair(&srv_v2);
    server_certs.replace(CertTable::new(s2_chain, s2_key).unwrap());

    let (mut c_mid, mut s_mid, from_c, from_s, mut wire_mid) = connect(&server_cfg, &client_cfg);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(
        c_mid.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        s_mid.verified_name(),
        Some(VerifiedName::Dns("client-v1.peer.test".into()))
    );
    exchange_pair(&mut c_mid, &mut s_mid, &mut wire_mid, "dual-ca-mixed");

    // Phase 3: Rotate client leaf cert to ca_next; mismatched key is refused
    // without disturbing the active identity.
    assert!(
        client_identity
            .replace(cli_v2.0.clone(), cli_v1.1.clone_key())
            .is_err()
    );
    assert_eq!(client_identity.generation(), 0);
    let (c2_chain, c2_key) = clone_pair(&cli_v2);
    client_identity.replace(c2_chain, c2_key).unwrap();
    assert_eq!(client_identity.generation(), 1);

    let (mut c_v2, mut s_v2, from_c, from_s, mut wire_v2) = connect(&server_cfg, &client_cfg);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(
        s_v2.verified_name(),
        Some(VerifiedName::Dns("client-v2.peer.test".into()))
    );
    exchange_pair(&mut c_v2, &mut s_v2, &mut wire_v2, "dual-ca-both-v2");

    // Original live connection remains healthy throughout Dual-CA + leaf swaps.
    exchange_pair(&mut live_c, &mut live_s, &mut live_wire, "phase-3-live");

    // Phase 4: Retire ca_current, leaving only [ca_next].
    client_certs.replace(ClientCerts::new(vec![ca_next.der()], Crls::default()).unwrap());
    server_roots.replace(ServerRoots::new(vec![ca_next.der()], Crls::default()).unwrap());
    assert_eq!(client_certs.generation(), 2);
    assert_eq!(server_roots.generation(), 2);

    // New connections with ca_next leaves continue to succeed.
    let (mut c_new, mut s_new, from_c, from_s, mut wire_new) = connect(&server_cfg, &client_cfg);
    assert_eq!(from_c, vec![ConnEvent::Connected]);
    assert_eq!(from_s, vec![ConnEvent::Connected]);
    assert_eq!(
        c_new.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        s_new.verified_name(),
        Some(VerifiedName::Dns("client-v2.peer.test".into()))
    );
    exchange_pair(&mut c_new, &mut s_new, &mut wire_new, "post-retire-v2");

    // A stale client still presenting cli_v1 (signed by retired ca_current) is
    // rejected on new handshakes.
    let (stale_chain, stale_key) = clone_pair(&cli_v1);
    let stale_id = Arc::new(ClientIdentity::new(stale_chain, stale_key).unwrap());
    let stale_cfg = mutual_client_config_from(server_roots.clone(), stale_id, ALPN).unwrap();
    let (_, _, _, from_s, _) = connect(&server_cfg, &stale_cfg);
    assert!(
        refused(&from_s),
        "expected retired CA rejection: {from_s:?}"
    );

    // And the original live connection established in Phase 1 STILL exchanges
    // application traffic uninterrupted without ever dropping.
    exchange_pair(&mut live_c, &mut live_s, &mut live_wire, "phase-4-live");
    assert!(server_roots.lookups() >= 4);
    assert!(client_identity.lookups() >= 4);
}

#[test]
fn resumption_builders_reject_early_data_with_stateless_tickets() {
    let (chain, key) = identity();
    let certs = Arc::new(ServerCerts::new(
        CertTable::new(chain.clone(), key.clone_key()).unwrap(),
    ));
    let resumption = TlsSessionResumptionConfig {
        early_data: true,
        ..TlsSessionResumptionConfig::default()
    };
    assert!(resumption.stateless_tickets);
    let entropy = SimRng::new(0x0376_0001);

    assert!(matches!(
        server_config_with_resumption(
            chain,
            key,
            ALPN,
            TlsProfile::HybridPq,
            &resumption,
            &entropy,
        ),
        Err(TransportError::Config(_))
    ));
    assert!(matches!(
        server_config_from_with_resumption(
            certs,
            None,
            ALPN,
            TlsProfile::HybridPq,
            &resumption,
            &entropy,
        ),
        Err(TransportError::Config(_))
    ));
}

#[test]
fn stateful_early_data_accepts_once_and_rejects_replayed_first_flight() {
    use std::io::{Read as _, Write as _};

    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();

    let resumption = TlsSessionResumptionConfig {
        stateless_tickets: false,
        early_data: true,
        tickets_per_handshake: 2,
        ..TlsSessionResumptionConfig::default()
    };
    let server_cfg = server_config_with_resumption(
        chain,
        key,
        ALPN,
        TlsProfile::HybridPq,
        &resumption,
        &SimRng::new(0x0376_0002),
    )
    .unwrap();
    let store = client_session_cache(16);
    let client_cfg =
        client_config_with_resumption(roots, ALPN, TlsProfile::HybridPq, store, true).unwrap();
    let name = zero_rs_transport::pki_types::ServerName::try_from("localhost").unwrap();

    let drive = |c: &mut rustls::ClientConnection, s: &mut rustls::ServerConnection| {
        let mut buf = Vec::new();
        for _ in 0..32 {
            let mut moved = false;
            while c.wants_write() {
                buf.clear();
                c.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    moved = true;
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets().unwrap();
                }
            }
            while s.wants_write() {
                buf.clear();
                s.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    moved = true;
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets().unwrap();
                }
            }
            if !moved {
                break;
            }
        }
    };

    // Initial full handshake to obtain stateful single-use tickets.
    let mut c_init = rustls::ClientConnection::new(client_cfg.clone(), name.clone()).unwrap();
    let mut s_init = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
    drive(&mut c_init, &mut s_init);
    assert!(!c_init.is_handshaking() && !s_init.is_handshaking());
    // Flush NewSessionTicket messages sent by the server after handshake.
    let mut ticket_buf = Vec::new();
    s_init.write_tls(&mut ticket_buf).unwrap();
    c_init.read_tls(&mut ticket_buf.as_slice()).unwrap();
    c_init.process_new_packets().unwrap();

    // First resumed handshake accepts 0-RTT early data.
    let mut c_first = rustls::ClientConnection::new(client_cfg.clone(), name.clone()).unwrap();
    let mut s_first = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
    let wrote = c_first.early_data().unwrap().write(b"once").unwrap();
    assert_eq!(wrote, 4);
    drive(&mut c_first, &mut s_first);
    assert!(c_first.is_early_data_accepted());
    let mut got_early = Vec::new();
    s_first
        .early_data()
        .unwrap()
        .read_to_end(&mut got_early)
        .unwrap();
    assert_eq!(got_early, b"once");

    // Second resumed handshake: capture the exact first flight, consume the
    // single-use ticket on `s_consume`, then replay that exact first flight to
    // `s_replay` and confirm early data is rejected.
    let mut c_replay = rustls::ClientConnection::new(client_cfg, name).unwrap();
    let wrote = c_replay.early_data().unwrap().write(b"replay").unwrap();
    assert_eq!(wrote, 6);
    let mut first_flight = Vec::new();
    while c_replay.wants_write() {
        c_replay.write_tls(&mut first_flight).unwrap();
    }
    assert!(!first_flight.is_empty());

    let mut s_consume = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
    s_consume.read_tls(&mut first_flight.as_slice()).unwrap();
    s_consume.process_new_packets().unwrap();
    let mut consumed = Vec::new();
    s_consume
        .early_data()
        .unwrap()
        .read_to_end(&mut consumed)
        .unwrap();
    assert_eq!(consumed, b"replay");

    let mut s_replay = rustls::ServerConnection::new(server_cfg).unwrap();
    s_replay.read_tls(&mut first_flight.as_slice()).unwrap();
    s_replay.process_new_packets().unwrap();
    assert!(s_replay.early_data().is_none());
    drive(&mut c_replay, &mut s_replay);
    assert!(!c_replay.is_early_data_accepted());
    assert!(!c_replay.is_handshaking() && !s_replay.is_handshaking());
}
