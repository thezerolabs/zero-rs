//! Deterministic simulation tests verifying post-quantum (`ML-DSA-65`) and
//! classical (`Ed25519`, `ES256`, `RS256`) signature helpers plus injectable
//! [`Entropy`] (`SimRng`) determinism across `zr-wire`, `zr-seal`, `zr-auth`,
//! and `zr-transport`.

#![forbid(unsafe_code)]

use zr_auth::{Claims, Keys, TokenId, issue, verify};
use zr_base::{Entropy, SimRng};
use zr_core::Timestamp;
use zr_seal::{Algorithm, CounterNonces, KeyRing, Kind, envelope};
use zr_transport::rustls::server::ProducesTickets;
use zr_transport::{
    Aes256GcmTicketer, DEFAULT_TICKET_LIFETIME_SECS, QuicConfig, QuicEndpoint, QuicGroup,
};
use zr_wire::crypto::{
    CryptoError, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, ES256_PUBLIC_KEY_LEN,
    ES256_SIGNATURE_LEN, Ed25519KeyPair, Es256KeyPair, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, MlDsa65KeyPair, RS256_MIN_MODULUS_LEN, Rs256KeyPair, SignatureAlg,
    sign_ed25519, sign_es256, sign_rs256, verify_ed25519, verify_es256, verify_es256_asn1,
    verify_ml_dsa_65, verify_rs256, verify_signature,
};

const PAYLOAD: &[u8] = b"deterministic simulation cryptographic test payload";
const TAMPERED: &[u8] = b"deterministic simulation cryptographic test payloaX";

#[test]
fn ml_dsa_65_keygen_is_bit_for_bit_deterministic_and_roundtrips_under_sim_rng() {
    for seed in [0x0310_0001u64, 0x0310_0002, 0x0310_0003] {
        let rng_a = SimRng::new(seed);
        let rng_b = SimRng::new(seed);
        let rng_other = SimRng::new(seed ^ 0x55aa_55aa);

        let kp_a = MlDsa65KeyPair::generate(&rng_a).unwrap();
        let kp_b = MlDsa65KeyPair::generate(&rng_b).unwrap();
        let kp_other = MlDsa65KeyPair::generate(&rng_other).unwrap();

        assert_eq!(kp_a.public_key_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());
        assert_eq!(
            kp_a.public_key_spki_der().unwrap(),
            kp_b.public_key_spki_der().unwrap()
        );
        assert_ne!(kp_a.public_key_bytes(), kp_other.public_key_bytes());

        let sig_a = kp_a.sign(PAYLOAD).unwrap();
        let sig_b = kp_b.sign(PAYLOAD).unwrap();
        assert_eq!(sig_a.len(), ML_DSA_65_SIGNATURE_LEN);
        assert_eq!(sig_b.len(), ML_DSA_65_SIGNATURE_LEN);

        // Signatures from both identical key pairs verify against raw and SPKI
        // public keys and through unified verify_signature.
        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_ml_dsa_65(kp_a.public_key_bytes(), PAYLOAD, &sig_a).is_ok());
        assert!(verify_ml_dsa_65(&spki, PAYLOAD, &sig_b).is_ok());
        assert!(verify_signature(SignatureAlg::MlDsa65, &spki, PAYLOAD, &sig_a).is_ok());

        // Reloading from PKCS#8 yields identical public bytes and verifies.
        let reloaded = MlDsa65KeyPair::from_pkcs8(&kp_a.to_pkcs8().unwrap()).unwrap();
        assert_eq!(reloaded.public_key_bytes(), kp_a.public_key_bytes());
        assert!(reloaded.verify(PAYLOAD, &sig_a).is_ok());

        // Tampering or verifying under a different key fails closed.
        assert_eq!(
            verify_ml_dsa_65(kp_a.public_key_bytes(), TAMPERED, &sig_a),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            verify_ml_dsa_65(kp_other.public_key_bytes(), PAYLOAD, &sig_a),
            Err(CryptoError::VerificationFailed)
        );
    }
}

#[test]
fn ed25519_keygen_and_signatures_are_bit_for_bit_identical_under_sim_rng() {
    for seed in [0x0310_0101u64, 0x0310_0102, 0x0310_0103] {
        let rng_a = SimRng::new(seed);
        let rng_b = SimRng::new(seed);
        let rng_other = SimRng::new(seed.wrapping_add(100));

        let kp_a = Ed25519KeyPair::generate(&rng_a).unwrap();
        let kp_b = Ed25519KeyPair::generate(&rng_b).unwrap();
        let kp_other = Ed25519KeyPair::generate(&rng_other).unwrap();

        assert_eq!(kp_a.public_key_bytes().len(), ED25519_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());
        assert_ne!(kp_a.public_key_bytes(), kp_other.public_key_bytes());

        let sig_a = sign_ed25519(&kp_a, PAYLOAD).unwrap();
        let sig_b = sign_ed25519(&kp_b, PAYLOAD).unwrap();
        assert_eq!(sig_a.len(), ED25519_SIGNATURE_LEN);
        assert_eq!(sig_a, sig_b);

        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_ed25519(kp_a.public_key_bytes(), PAYLOAD, &sig_a).is_ok());
        assert!(verify_signature(SignatureAlg::Ed25519, &spki, PAYLOAD, &sig_a).is_ok());
        assert_eq!(
            verify_ed25519(kp_a.public_key_bytes(), TAMPERED, &sig_a),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            verify_ed25519(kp_other.public_key_bytes(), PAYLOAD, &sig_a),
            Err(CryptoError::VerificationFailed)
        );
    }
}

#[test]
fn es256_keygen_is_bit_for_bit_deterministic_and_roundtrips_fixed_and_asn1() {
    for seed in [0x0310_0201u64, 0x0310_0202, 0x0310_0203] {
        let rng_a = SimRng::new(seed);
        let rng_b = SimRng::new(seed);
        let rng_other = SimRng::new(seed.wrapping_add(100));

        let kp_a = Es256KeyPair::generate(&rng_a).unwrap();
        let kp_b = Es256KeyPair::generate(&rng_b).unwrap();
        let kp_other = Es256KeyPair::generate(&rng_other).unwrap();

        assert_eq!(kp_a.public_key_bytes().len(), ES256_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());
        assert_eq!(
            kp_a.public_key_spki_der().unwrap(),
            kp_b.public_key_spki_der().unwrap()
        );
        assert_ne!(kp_a.public_key_bytes(), kp_other.public_key_bytes());

        let sig_fixed = sign_es256(&kp_a, PAYLOAD).unwrap();
        assert_eq!(sig_fixed.len(), ES256_SIGNATURE_LEN);
        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_es256(kp_a.public_key_bytes(), PAYLOAD, &sig_fixed).is_ok());
        assert!(verify_signature(SignatureAlg::Es256, &spki, PAYLOAD, &sig_fixed).is_ok());
        assert_eq!(
            verify_es256(kp_a.public_key_bytes(), TAMPERED, &sig_fixed),
            Err(CryptoError::VerificationFailed)
        );

        let sig_asn1 = kp_b.sign_asn1(PAYLOAD).unwrap();
        assert!(verify_es256_asn1(kp_a.public_key_bytes(), PAYLOAD, &sig_asn1).is_ok());
        assert!(verify_signature(SignatureAlg::Es256Asn1, &spki, PAYLOAD, &sig_asn1).is_ok());
        assert_eq!(
            verify_es256_asn1(kp_other.public_key_bytes(), PAYLOAD, &sig_asn1),
            Err(CryptoError::VerificationFailed)
        );
    }
}

#[test]
fn rs256_roundtrip_and_deterministic_signatures_across_reloads() {
    let kp = Rs256KeyPair::generate_2048().unwrap();
    assert_eq!(kp.modulus_len(), RS256_MIN_MODULUS_LEN);

    let pkcs8 = kp.to_pkcs8().unwrap();
    let kp_reloaded = Rs256KeyPair::from_pkcs8(&pkcs8).unwrap();
    assert_eq!(kp.public_key_der(), kp_reloaded.public_key_der());
    assert_eq!(
        kp.public_key_spki_der().unwrap(),
        kp_reloaded.public_key_spki_der().unwrap()
    );

    let sig_a = sign_rs256(&kp, PAYLOAD).unwrap();
    let sig_b = sign_rs256(&kp_reloaded, PAYLOAD).unwrap();
    assert_eq!(sig_a.len(), RS256_MIN_MODULUS_LEN);
    assert_eq!(sig_a, sig_b);

    let spki = kp.public_key_spki_der().unwrap();
    assert!(verify_rs256(kp.public_key_der(), PAYLOAD, &sig_a).is_ok());
    assert!(verify_signature(SignatureAlg::Rs256, &spki, PAYLOAD, &sig_a).is_ok());
    assert_eq!(
        verify_rs256(kp.public_key_der(), TAMPERED, &sig_a),
        Err(CryptoError::VerificationFailed)
    );
}

#[test]
fn injected_sim_rng_gives_bit_for_bit_identical_seal_auth_and_transport_outputs() {
    let seed = 0x51a1_cafe_1440_0145u64;

    // 1. zr-seal: AES-256-GCM and ChaCha20-Poly1305 envelopes repeat bit-for-bit.
    for alg in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let run_seal = || {
            let rng = SimRng::new(seed);
            let key_bytes = rng.array::<32>().unwrap();
            let ring = KeyRing::new(1, alg, &key_bytes).unwrap();
            let nonces = CounterNonces::seeded_by(&rng).unwrap();
            let mut out = Vec::new();
            envelope::seal(&ring, &nonces, Kind::Fact, PAYLOAD, &mut out).unwrap();
            assert_eq!(envelope::open(&ring, Kind::Fact, &out).unwrap(), PAYLOAD);
            out
        };
        let sealed_a = run_seal();
        let sealed_b = run_seal();
        assert_eq!(sealed_a, sealed_b, "seal determinism failed for {alg:?}");
    }

    // 2. zr-auth: generated keys, token ids, and issued tokens repeat bit-for-bit.
    let run_auth = || {
        let rng = SimRng::new(seed);
        let keys = Keys::generate(7, &rng).unwrap();
        let token_id = TokenId::generate(&rng).unwrap();
        let claims = Claims::new("sim-node", Timestamp(20_000))
            .unwrap()
            .with_tenant("sim-tenant")
            .unwrap()
            .with_id(token_id)
            .with_issued_at(Timestamp(1_000));
        let token = issue(&keys, &claims);
        assert_eq!(
            verify(&keys, token.as_bytes(), Timestamp(10_000)),
            Ok(claims)
        );
        token
    };
    assert_eq!(run_auth(), run_auth());

    // 3. zr-transport: AES-256-GCM session tickets and entropy-seeded QUIC groups
    //    repeat bit-for-bit without invoking OS randomness.
    let run_ticket = || {
        let rng = SimRng::new(seed);
        let ticketer = Aes256GcmTicketer::new(DEFAULT_TICKET_LIFETIME_SECS, &rng).unwrap();
        let ct = ticketer.encrypt(PAYLOAD).unwrap();
        assert_eq!(ticketer.decrypt(&ct).as_deref(), Some(PAYLOAD));
        ct
    };
    assert_eq!(run_ticket(), run_ticket());

    // 4. zr-wire: every Entropy-taking key generator repeats bit-for-bit from the same seed.
    let run_wire_keygen = || {
        let rng = SimRng::new(seed);
        (
            MlDsa65KeyPair::generate(&rng).unwrap().to_pkcs8().unwrap(),
            Ed25519KeyPair::generate(&rng).unwrap().to_pkcs8().unwrap(),
            Es256KeyPair::generate(&rng).unwrap().to_pkcs8().unwrap(),
        )
    };
    assert_eq!(run_wire_keygen(), run_wire_keygen());

    let group_a = QuicGroup::with_entropy(4, &SimRng::new(seed)).unwrap();
    let group_b = QuicGroup::with_entropy(4, &SimRng::new(seed)).unwrap();
    let group_c = QuicGroup::with_entropy(4, &SimRng::new(seed ^ 0x9999)).unwrap();
    assert_eq!(group_a.members(), 4);
    assert_eq!(group_b.members(), 4);
    assert!(
        QuicGroup::new(4)
            .unwrap()
            .deterministic_fingerprint()
            .is_none()
    );
    let fp_a = group_a.deterministic_fingerprint().expect("seeded fp a");
    let fp_b = group_b.deterministic_fingerprint().expect("seeded fp b");
    let fp_c = group_c.deterministic_fingerprint().expect("seeded fp c");
    assert_eq!(fp_a, fp_b);
    assert_ne!(fp_a, fp_c);

    for member in 0..4usize {
        let cids_a = group_a.sample_cids(member, 8);
        let cids_b = group_b.sample_cids(member, 8);
        let cids_c = group_c.sample_cids(member, 8);
        assert_eq!(cids_a, cids_b);
        assert_ne!(cids_a, cids_c);
        for cid in &cids_a {
            let mut short_pkt = Vec::with_capacity(1 + cid.len() + 32);
            short_pkt.push(0x40);
            short_pkt.extend_from_slice(cid);
            short_pkt.extend_from_slice(&[0u8; 32]);
            assert_eq!(group_a.member_of(&short_pkt), Some(member));
            assert_eq!(group_b.member_of(&short_pkt), Some(member));
        }
    }

    assert!(
        QuicEndpoint::new_with_entropy(QuicConfig::default(), None, &SimRng::new(seed)).is_ok()
    );

    let reset_bytes = |group: &QuicGroup, ep_seed: u64, member: usize| -> Vec<u8> {
        let mut ep = QuicEndpoint::in_group_with_entropy(
            QuicConfig::default(),
            None,
            &SimRng::new(ep_seed),
            group,
            member,
        )
        .unwrap();
        let cid = group.sample_cids(member, 1)[0];
        let mut unknown = Vec::with_capacity(1 + cid.len() + 64);
        unknown.push(0x40);
        unknown.extend_from_slice(&cid);
        unknown.extend_from_slice(&[0xaa; 64]);
        let peer =
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4433);
        ep.handle_datagram(1_000_000, peer, None, None, &unknown);
        let mut tx = Vec::new();
        let _ = ep.poll_transmit(1_000_000, &mut tx);
        tx
    };
    let reset_a = reset_bytes(&group_a, seed, 2);
    let reset_b = reset_bytes(&group_b, seed, 2);
    let reset_c = reset_bytes(&group_c, seed ^ 0x9999, 2);
    assert!(
        !reset_a.is_empty(),
        "expected stateless reset datagram bytes"
    );
    assert_eq!(reset_a, reset_b);
    assert_ne!(reset_a, reset_c);
}

#[test]
fn seeded_sim_world_with_pq_and_classical_crypto_is_bit_for_bit_repeatable() {
    use std::sync::Arc;
    use zero_rs_sim::{LOG_DIR, SimConfig, World};
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    };
    use zr_engine::Outcome;

    #[derive(Clone)]
    struct CryptoWorldApp {
        pq_pub: Vec<u8>,
        ed_pub: Vec<u8>,
        auth_keys: Arc<Keys>,
        seal_ring: Arc<KeyRing>,
        group_fp: [u8; 32],
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CryptoCmd {
        ed_sig: Vec<u8>,
        token: Vec<u8>,
        sealed: Vec<u8>,
        group_fp: [u8; 32],
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CryptoFact {
        ed_sig: Vec<u8>,
        token: Vec<u8>,
        sealed: Vec<u8>,
        group_fp: [u8; 32],
    }

    impl App for CryptoWorldApp {
        type Command = CryptoCmd;
        type Query = ();
        type Fact = CryptoFact;
        type Reply = u64;
        type Answer = Vec<[u8; 32]>;
        type Rejection = &'static str;
        type State = Vec<[u8; 32]>;

        fn init(&self, _partition: PartitionId) -> Self::State {
            Vec::new()
        }

        fn decide(
            &self,
            state: &Self::State,
            cmd: &Self::Command,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<u64, &'static str> {
            verify_ed25519(&self.ed_pub, PAYLOAD, &cmd.ed_sig).map_err(|_| "bad ed25519")?;
            verify(&self.auth_keys, &cmd.token, Timestamp(10_000)).map_err(|_| "bad token")?;
            let opened = envelope::open(&self.seal_ring, Kind::Fact, &cmd.sealed)
                .map_err(|_| "bad sealed")?;
            if opened != PAYLOAD
                || cmd.group_fp != self.group_fp
                || self.pq_pub.len() != ML_DSA_65_PUBLIC_KEY_LEN
            {
                return Err("mismatch");
            }
            facts.push(CryptoFact {
                ed_sig: cmd.ed_sig.clone(),
                token: cmd.token.clone(),
                sealed: cmd.sealed.clone(),
                group_fp: cmd.group_fp,
            });
            Ok(state.len() as u64 + 1)
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
            state.push(fact.group_fp);
        }

        fn query(&self, state: &Self::State, _query: &(), _ctx: &QueryCtx<'_>) -> Self::Answer {
            state.clone()
        }

        fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&(fact.ed_sig.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.ed_sig);
            out.extend_from_slice(&(fact.token.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.token);
            out.extend_from_slice(&(fact.sealed.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.sealed);
            out.extend_from_slice(&fact.group_fp);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            let mut pos = 0usize;
            let take = |pos: &mut usize, n: usize| -> Result<&[u8], CodecError> {
                let end = pos
                    .checked_add(n)
                    .ok_or_else(|| CodecError::new("overflow"))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| CodecError::new("truncated"))?;
                *pos = end;
                Ok(slice)
            };
            let take_vec = |pos: &mut usize| -> Result<Vec<u8>, CodecError> {
                let len = u32::from_le_bytes(take(pos, 4)?.try_into().unwrap()) as usize;
                Ok(take(pos, len)?.to_vec())
            };
            let ed_sig = take_vec(&mut pos)?;
            let token = take_vec(&mut pos)?;
            let sealed = take_vec(&mut pos)?;
            let fp: [u8; 32] = take(&mut pos, 32)?.try_into().unwrap();
            if pos != bytes.len() {
                return Err(CodecError::new("trailing"));
            }
            Ok(DecodeOutcome::Value(CryptoFact {
                ed_sig,
                token,
                sealed,
                group_fp: fp,
            }))
        }

        fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad reply len"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
        }
    }

    type WorldTrace = (Vec<u64>, Vec<[u8; 32]>, Vec<(String, Vec<u8>)>);
    let run_world = |seed: u64| -> WorldTrace {
        let master = SimRng::new(seed);
        let pq_rng = master.fork();
        let ed_rng = master.fork();
        let auth_rng = master.fork();
        let seal_rng = master.fork();
        let group_rng = master.fork();

        // Deterministic ML-DSA-65 keygen + signature verification (hedged
        // signature bytes are intentionally NOT persisted into WAL facts).
        let pq_kp = MlDsa65KeyPair::generate(&pq_rng).unwrap();
        let pq_pub = pq_kp.public_key_bytes().to_vec();
        let pq_sig = pq_kp.sign(PAYLOAD).unwrap();
        assert!(
            verify_signature(
                SignatureAlg::MlDsa65,
                &pq_kp.public_key_spki_der().unwrap(),
                PAYLOAD,
                &pq_sig,
            )
            .is_ok()
        );

        let ed_kp = Ed25519KeyPair::generate(&ed_rng).unwrap();
        let ed_pub = ed_kp.public_key_bytes().to_vec();
        let ed_sig = sign_ed25519(&ed_kp, PAYLOAD).unwrap().to_vec();

        let auth_keys = Arc::new(Keys::generate(1, &auth_rng).unwrap());
        let token_id = TokenId::generate(&auth_rng).unwrap();
        let claims = Claims::new("sim-node", Timestamp(20_000))
            .unwrap()
            .with_tenant("sim-tenant")
            .unwrap()
            .with_id(token_id)
            .with_issued_at(Timestamp(1_000));
        let token = issue(&auth_keys, &claims).into_bytes();

        let key_bytes = seal_rng.array::<32>().unwrap();
        let seal_ring = Arc::new(KeyRing::new(1, Algorithm::Aes256Gcm, &key_bytes).unwrap());
        let nonces = CounterNonces::seeded_by(&seal_rng).unwrap();

        let group = QuicGroup::with_entropy(4, &group_rng).unwrap();
        let group_fp = group.deterministic_fingerprint().unwrap();

        let app = CryptoWorldApp {
            pq_pub,
            ed_pub,
            auth_keys,
            seal_ring: Arc::clone(&seal_ring),
            group_fp,
        };
        let mut world = World::new(
            app,
            SimConfig {
                seed,
                segment_size: 16 * 1024,
                ..SimConfig::default()
            },
        )
        .unwrap();

        let mut replies = Vec::new();
        for i in 0..8u64 {
            let mut sealed = Vec::new();
            envelope::seal(&seal_ring, &nonces, Kind::Fact, PAYLOAD, &mut sealed).unwrap();
            let key = format!("crypto/{i:02}");
            let tok = world.command(
                key.as_bytes(),
                None,
                CryptoCmd {
                    ed_sig: ed_sig.clone(),
                    token: token.clone(),
                    sealed,
                    group_fp,
                },
            );
            for (t, out) in world.settle() {
                if t == tok {
                    match out {
                        Outcome::Accepted { reply, .. } => replies.push(reply),
                        other => panic!("unexpected outcome: {other:?}"),
                    }
                }
            }
        }

        world.crash().unwrap();
        world.check().unwrap();

        let qtok = world.query(b"crypto/00", None, ());
        let state = world
            .settle()
            .into_iter()
            .find_map(|(t, out)| match out {
                Outcome::Answer { answer, .. } if t == qtok => Some(answer),
                _ => None,
            })
            .expect("query answer");
        assert_eq!(state.len(), 8);

        let log_dir = world.disk().dir(LOG_DIR);
        let mut segs: Vec<String> = log_dir
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| n.ends_with(".seg"))
            .collect();
        segs.sort();
        assert!(!segs.is_empty());
        let seg_bytes: Vec<(String, Vec<u8>)> = segs
            .into_iter()
            .map(|name| {
                let f = log_dir.open(&name).unwrap();
                let len = f.len().unwrap() as usize;
                let mut buf = vec![0u8; len];
                if len > 0 {
                    f.read_at(0, &mut buf).unwrap();
                }
                (name, buf)
            })
            .collect();
        (replies, state, seg_bytes)
    };

    let (rep_a, state_a, segs_a) = run_world(0x0416_0001);
    let (rep_b, state_b, segs_b) = run_world(0x0416_0001);
    let (_rep_c, state_c, segs_c) = run_world(0x0416_0002);

    assert_eq!(rep_a, rep_b);
    assert_eq!(state_a, state_b);
    assert_eq!(segs_a, segs_b);
    assert_eq!(rep_a, (1..=8).collect::<Vec<_>>());
    assert_ne!(state_a, state_c);
    assert_ne!(segs_a, segs_c);
}
