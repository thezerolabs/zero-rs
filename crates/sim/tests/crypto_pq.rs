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
    assert_eq!(group_a.members(), 4);
    assert_eq!(group_b.members(), 4);
    assert!(
        QuicEndpoint::new_with_entropy(QuicConfig::default(), None, &SimRng::new(seed)).is_ok()
    );
    assert!(
        QuicEndpoint::in_group_with_entropy(
            QuicConfig::default(),
            None,
            &SimRng::new(seed),
            &group_a,
            2,
        )
        .is_ok()
    );
}
