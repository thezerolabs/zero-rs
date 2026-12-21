//! Golden vectors, context-bound AAD checks (facts, replies, snapshots),
//! permanent key tombstones, and non-self-destroying key selection tests for
//! envelope version 2 and version-1 compatibility.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use zero_rs_seal::envelope::{
    self, AadContext, ContextError, Header, OVERHEAD, OpenV2Error, SealV2Error, VERSION,
    VERSION_V2, VERSION_V3,
};
use zero_rs_seal::keys::{
    KeyError, KeyLookup, KeyState, KeyStore, RetireError, SealKey, Tombstone, TombstoneError,
};
use zero_rs_seal::scope::{self, FactRole, GuardError, KeyChoice, SealMode};
use zero_rs_seal::{Algorithm, KeyRing, Kind, NONCE_LEN, NonceSource, OpenError, Sealed};
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
    Position, QueryCtx, SnapshotCtx, Timestamp,
};

const KEY_ID: u32 = 0x0102_0304;
const KEY_BYTES: [u8; 32] = [0x42; 32];
const KEY_SCOPE: [u8; 32] = [0x99; 32];
const KEY_DEPLOY: [u8; 32] = [0x11; 32];
const FIXED_NONCE: [u8; NONCE_LEN] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const PART: PartitionId = 7;
const LSN: Lsn = Lsn(0x0102_0304_0506_0708);
const RKEY: &[u8] = b"acme/eu/order-1";

// Golden vectors verified independently against NIST SP 800-38D (AES-256-GCM)
// and RFC 8439 (ChaCha20-Poly1305).
const V1_FACT_GCM: &str =
    "01010203040102030405060708090a0b0cd39b4538600578fcde4ff4d8f4e22a7bd7728bf5165a34";
const V1_REPLY_CHACHA: &str =
    "01010203040102030405060708090a0b0ccc74e39b366584a128a2408b806c78ba72f9ad1bf70163d7";
const V1_SNAP_GCM: &str =
    "01010203040102030405060708090a0b0cc694473c600578bc3c0626a8779ffdf98338624b913cab";

const AAD_V2_FACT: &str = "7a722d7365616c2d666163742d7632040302010700000008070605040302010f00000061636d652f65752f6f726465722d31";
const AAD_V2_REPLY: &str = "7a722d7365616c2d7265706c792d7632040302010700000008070605040302010f00000061636d652f65752f6f726465722d31";
const AAD_V2_SNAP: &str = "7a722d7365616c2d736e61702d763204030201070000000807060504030201";

const V2_FACT_GCM: &str =
    "02010203040102030405060708090a0b0cd39b453860057b9021e1a38b033571936a885ce8bc546e";
const V2_FACT_CHACHA: &str =
    "02010203040102030405060708090a0b0cd870f083623ec09be534951d62a3ab8eed10f69ef33751";
const V2_REPLY_GCM: &str =
    "02010203040102030405060708090a0b0cc79f5620345e3f31b288630af15f4b22dad792c9d926bdc2";
const V2_REPLY_CHACHA: &str =
    "02010203040102030405060708090a0b0ccc74e39b366584a256fc443116466dcd7cef3e140a20c3c9";
const V2_SNAP_GCM: &str =
    "02010203040102030405060708090a0b0cc694473c60057bfe1656c547771cd320a29eb06740552f";
const V2_SNAP_CHACHA: &str =
    "02010203040102030405060708090a0b0ccd7ff287623ec014d1340624a2a29a8a233f0ed707c60b";

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct CountingNonces {
    next: Mutex<u64>,
    limit: usize,
    drawn: AtomicUsize,
}

impl CountingNonces {
    fn one(nonce: [u8; NONCE_LEN]) -> SingleNonce {
        SingleNonce {
            nonce: Mutex::new(Some(nonce)),
            drawn: AtomicUsize::new(0),
        }
    }

    fn seq(limit: usize) -> CountingNonces {
        CountingNonces {
            next: Mutex::new(1),
            limit,
            drawn: AtomicUsize::new(0),
        }
    }

    fn drawn(&self) -> usize {
        self.drawn.load(Ordering::Relaxed)
    }
}

impl NonceSource for CountingNonces {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let mut guard = self.next.lock().unwrap();
        let n = *guard;
        if (n as usize) > self.limit {
            return None;
        }
        *guard = n + 1;
        self.drawn.fetch_add(1, Ordering::Relaxed);
        let mut out = [0u8; NONCE_LEN];
        out[4..].copy_from_slice(&n.to_be_bytes());
        Some(out)
    }
}

struct SingleNonce {
    nonce: Mutex<Option<[u8; NONCE_LEN]>>,
    drawn: AtomicUsize,
}

impl SingleNonce {
    fn drawn(&self) -> usize {
        self.drawn.load(Ordering::Relaxed)
    }
}

impl NonceSource for SingleNonce {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let n = self.nonce.lock().unwrap().take()?;
        self.drawn.fetch_add(1, Ordering::Relaxed);
        Some(n)
    }
}

fn pos(partition: PartitionId, lsn: u64) -> Position {
    Position {
        partition,
        lsn: Lsn(lsn),
    }
}

fn fact_ctx(partition: PartitionId, lsn: u64, key: &[u8]) -> AadContext<'_> {
    AadContext::Fact(CodecCtx::new(partition, key, pos(partition, lsn)))
}

fn reply_ctx(partition: PartitionId, lsn: u64, key: &[u8]) -> AadContext<'_> {
    AadContext::Reply(CodecCtx::new(partition, key, pos(partition, lsn)))
}

fn snap_ctx(partition: PartitionId, lsn: u64) -> AadContext<'static> {
    AadContext::Snapshot(SnapshotCtx::new(partition, pos(partition, lsn)))
}

#[test]
fn golden_vectors_match_v1_and_v2_envelopes_for_both_ciphers() {
    let gcm = KeyRing::new(KEY_ID, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    let chacha = KeyRing::new(KEY_ID, Algorithm::ChaCha20Poly1305, &KEY_BYTES).unwrap();

    let cctx = CodecCtx::new(
        PART,
        RKEY,
        Position {
            partition: PART,
            lsn: LSN,
        },
    );
    let sctx = SnapshotCtx::new(
        PART,
        Position {
            partition: PART,
            lsn: LSN,
        },
    );

    // Canonical v2 AAD byte vectors.
    for (ctx, hex_aad) in [
        (AadContext::Fact(cctx), AAD_V2_FACT),
        (AadContext::Reply(cctx), AAD_V2_REPLY),
        (AadContext::Snapshot(sctx), AAD_V2_SNAP),
    ] {
        let mut encoded = Vec::new();
        envelope::encode_aad_v2(ctx, KEY_ID, &mut encoded).unwrap();
        assert_eq!(encoded, unhex(hex_aad), "AAD mismatch for {ctx:?}");
    }

    // Legacy v1 golden envelopes.
    for (ring, kind, ctx, plain, hex_env) in [
        (
            &gcm,
            Kind::Fact,
            AadContext::Fact(cctx),
            b"fact-v1".as_slice(),
            V1_FACT_GCM,
        ),
        (
            &chacha,
            Kind::Reply,
            AadContext::Reply(cctx),
            b"reply-v1".as_slice(),
            V1_REPLY_CHACHA,
        ),
        (
            &gcm,
            Kind::Snapshot,
            AadContext::Snapshot(sctx),
            b"snap-v1".as_slice(),
            V1_SNAP_GCM,
        ),
    ] {
        let mut out = Vec::new();
        envelope::seal(
            ring,
            &CountingNonces::one(FIXED_NONCE),
            kind,
            plain,
            &mut out,
        )
        .unwrap();
        let expected = unhex(hex_env);
        assert_eq!(out, expected);
        assert_eq!(out.len(), plain.len() + OVERHEAD);
        assert_eq!(envelope::key_id(&out), Some(KEY_ID));
        assert_eq!(envelope::key_id_any(&out), Some(KEY_ID));
        assert_eq!(
            envelope::header(&out),
            Some(Header {
                version: VERSION,
                key_id: KEY_ID,
                nonce: FIXED_NONCE,
            })
        );
        assert_eq!(envelope::open(ring, kind, &expected).unwrap(), plain);
        assert_eq!(
            envelope::open_with_context(ring, ctx, &expected).unwrap(),
            DecodeOutcome::Value(plain.to_vec())
        );
        assert_eq!(
            envelope::open_v2(ring, ctx, &expected),
            Err(OpenV2Error::Version(VERSION))
        );
    }

    // Context-bound v2 golden envelopes across both ciphers and all 3 domains.
    for (ring, ctx, plain, hex_env) in [
        (
            &gcm,
            AadContext::Fact(cctx),
            b"fact-v2".as_slice(),
            V2_FACT_GCM,
        ),
        (
            &chacha,
            AadContext::Fact(cctx),
            b"fact-v2".as_slice(),
            V2_FACT_CHACHA,
        ),
        (
            &gcm,
            AadContext::Reply(cctx),
            b"reply-v2".as_slice(),
            V2_REPLY_GCM,
        ),
        (
            &chacha,
            AadContext::Reply(cctx),
            b"reply-v2".as_slice(),
            V2_REPLY_CHACHA,
        ),
        (
            &gcm,
            AadContext::Snapshot(sctx),
            b"snap-v2".as_slice(),
            V2_SNAP_GCM,
        ),
        (
            &chacha,
            AadContext::Snapshot(sctx),
            b"snap-v2".as_slice(),
            V2_SNAP_CHACHA,
        ),
    ] {
        let mut out = Vec::new();
        envelope::seal_v2(
            ring,
            &CountingNonces::one(FIXED_NONCE),
            ctx,
            plain,
            &mut out,
        )
        .unwrap();
        let expected = unhex(hex_env);
        assert_eq!(out, expected, "v2 vector mismatch for {ctx:?}");
        assert_eq!(out.len(), plain.len() + OVERHEAD);
        assert_eq!(out[0], VERSION_V2);
        // Legacy key_id stays v1-only; header/key_id_any accept v2.
        assert_eq!(envelope::key_id(&out), None);
        assert_eq!(envelope::key_id_any(&out), Some(KEY_ID));
        assert_eq!(
            envelope::header(&out),
            Some(Header {
                version: VERSION_V2,
                key_id: KEY_ID,
                nonce: FIXED_NONCE,
            })
        );
        // Legacy context-free opener refuses v2.
        assert_eq!(
            envelope::open(ring, ctx.kind(), &expected),
            Err(OpenError::Version(VERSION_V2))
        );
        assert_eq!(
            envelope::open_v2(ring, ctx, &expected).unwrap(),
            DecodeOutcome::Value(plain.to_vec())
        );
        assert_eq!(
            envelope::open_with_context(ring, ctx, &expected).unwrap(),
            DecodeOutcome::Value(plain.to_vec())
        );
    }
}

#[test]
fn v2_refuses_cross_domain_partition_position_key_and_corruption() {
    for alg in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let ring = KeyRing::new(1, alg, &KEY_BYTES).unwrap();
        let nonces = CountingNonces::seq(16);

        let f_ctx = fact_ctx(2, 40, b"acme/scope/k1");
        let r_ctx = reply_ctx(2, 40, b"acme/scope/k1");
        let s_ctx = snap_ctx(2, 40);

        let mut f_buf = Vec::new();
        let mut r_buf = Vec::new();
        let mut s_buf = Vec::new();
        envelope::seal_v2(&ring, &nonces, f_ctx, b"payload", &mut f_buf).unwrap();
        envelope::seal_v2(&ring, &nonces, r_ctx, b"payload", &mut r_buf).unwrap();
        envelope::seal_snapshot_v2(
            &ring,
            &nonces,
            SnapshotCtx::new(2, pos(2, 40)),
            b"state",
            &mut s_buf,
        )
        .unwrap();

        // Cross-domain swaps fail authentication.
        assert_eq!(
            envelope::open_with_context(&ring, r_ctx, &f_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_with_context(&ring, s_ctx, &f_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_with_context(&ring, f_ctx, &r_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_with_context(&ring, s_ctx, &r_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_with_context(&ring, f_ctx, &s_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_with_context(&ring, r_ctx, &s_buf),
            Err(OpenV2Error::Authentication)
        );

        // Cross-partition swaps fail (facts, replies, and snapshots).
        assert_eq!(
            envelope::open_v2(&ring, fact_ctx(3, 40, b"acme/scope/k1"), &f_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_v2(&ring, reply_ctx(3, 40, b"acme/scope/k1"), &r_buf),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            envelope::open_snapshot_with_context(&ring, SnapshotCtx::new(3, pos(3, 40)), &s_buf),
            Err(OpenV2Error::Authentication)
        );

        // Cross-position swaps fail (facts, replies, and snapshots).
        for other_lsn in [0, 39, 41, u64::MAX] {
            assert_eq!(
                envelope::open_v2(&ring, fact_ctx(2, other_lsn, b"acme/scope/k1"), &f_buf),
                Err(OpenV2Error::Authentication)
            );
            assert_eq!(
                envelope::open_v2(&ring, reply_ctx(2, other_lsn, b"acme/scope/k1"), &r_buf),
                Err(OpenV2Error::Authentication)
            );
            assert_eq!(
                envelope::open_snapshot_with_context(
                    &ring,
                    SnapshotCtx::new(2, pos(2, other_lsn)),
                    &s_buf
                ),
                Err(OpenV2Error::Authentication)
            );
        }

        // Cross-key swaps fail (facts and replies).
        for other_key in [
            b"".as_slice(),
            b"acme/scope/k2",
            b"acme/scope/k",
            b"acme/scope/k1\0",
        ] {
            assert_eq!(
                envelope::open_v2(&ring, fact_ctx(2, 40, other_key), &f_buf),
                Err(OpenV2Error::Authentication)
            );
            assert_eq!(
                envelope::open_v2(&ring, reply_ctx(2, 40, other_key), &r_buf),
                Err(OpenV2Error::Authentication)
            );
        }

        // Long routing key (> 256 B, exercises heap AAD path).
        let long_key = vec![b'k'; 1024];
        let mut long_buf = Vec::new();
        envelope::seal_v2(
            &ring,
            &nonces,
            fact_ctx(2, 41, &long_key),
            b"big",
            &mut long_buf,
        )
        .unwrap();
        assert_eq!(
            envelope::open_v2(&ring, fact_ctx(2, 41, &long_key), &long_buf).unwrap(),
            DecodeOutcome::Value(b"big".to_vec())
        );
        let mut flipped_key = long_key.clone();
        flipped_key[1023] ^= 1;
        assert_eq!(
            envelope::open_v2(&ring, fact_ctx(2, 41, &flipped_key), &long_buf),
            Err(OpenV2Error::Authentication)
        );

        // Truncation, trailing byte, bit flips, unknown versions.
        assert_eq!(
            envelope::open_v2(&ring, f_ctx, &[]),
            Err(OpenV2Error::TooShort)
        );
        assert_eq!(
            envelope::open_v2(&ring, f_ctx, &f_buf[..OVERHEAD - 1]),
            Err(OpenV2Error::TooShort)
        );
        assert_eq!(
            envelope::open_v2(&ring, f_ctx, &f_buf[..f_buf.len() - 1]),
            Err(OpenV2Error::Authentication)
        );
        let mut trailing = f_buf.clone();
        trailing.push(0);
        assert_eq!(
            envelope::open_v2(&ring, f_ctx, &trailing),
            Err(OpenV2Error::Authentication)
        );
        for bad_ver in [0u8, 4, 255] {
            let mut bad = f_buf.clone();
            bad[0] = bad_ver;
            assert_eq!(
                envelope::open_with_context(&ring, f_ctx, &bad),
                Err(OpenV2Error::Version(bad_ver))
            );
            assert_eq!(envelope::header(&bad), None);
        }
        for i in 5..f_buf.len() {
            let mut tampered = f_buf.clone();
            tampered[i] ^= 0x80;
            assert_eq!(
                envelope::open_v2(&ring, f_ctx, &tampered),
                Err(OpenV2Error::Authentication),
                "byte {i} flip was accepted"
            );
        }

        // Key-id relabelling fails authentication even when two ids share raw key bytes.
        let mut dup_ring = KeyRing::new(1, alg, &KEY_BYTES).unwrap();
        dup_ring.add(9, alg, &KEY_BYTES).unwrap();
        for (ctx, buf) in [(f_ctx, &f_buf), (r_ctx, &r_buf), (s_ctx, &s_buf)] {
            let mut relabelled = buf.clone();
            relabelled[1..5].copy_from_slice(&9u32.to_be_bytes());
            assert_eq!(
                envelope::open_v2(&dup_ring, ctx, &relabelled),
                Err(OpenV2Error::Authentication)
            );
        }
    }
}

#[test]
fn inconsistent_context_partition_fails_closed_without_spending_nonce() {
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    let nonces = CountingNonces::one(FIXED_NONCE);
    let bad = AadContext::Fact(CodecCtx::new(1, b"k", pos(2, 10)));
    let mut out = b"keep".to_vec();
    assert_eq!(
        envelope::seal_v2(&ring, &nonces, bad, b"plain", &mut out),
        Err(SealV2Error::Context(ContextError::PartitionMismatch {
            context: 1,
            position: 2,
        }))
    );
    assert_eq!(nonces.drawn(), 0);
    assert_eq!(out, b"keep");

    let mut v1 = Vec::new();
    envelope::seal(&ring, &nonces, Kind::Fact, b"plain", &mut v1).unwrap();
    assert_eq!(
        envelope::open_with_context(&ring, bad, &v1),
        Err(OpenV2Error::Context(ContextError::PartitionMismatch {
            context: 1,
            position: 2,
        }))
    );
}

#[test]
fn tombstone_lifecycle_and_position_ordering_rules() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_DEPLOY).unwrap();
    ring.add(10, Algorithm::ChaCha20Poly1305, &KEY_SCOPE)
        .unwrap();
    let nonces = CountingNonces::seq(32);

    // Seal v1 and v2 items under key 10 at various positions on partition 0.
    let mut v2_before = Vec::new();
    let mut v2_at_q = Vec::new();
    let mut v2_after_q = Vec::new();
    let mut v2_reply_before = Vec::new();
    let mut v2_snap_before = Vec::new();
    envelope::seal_v2_with_key(
        &ring,
        10,
        &nonces,
        fact_ctx(0, 5, b"s/a"),
        b"f5",
        &mut v2_before,
    )
    .unwrap();
    envelope::seal_v2_with_key(
        &ring,
        10,
        &nonces,
        fact_ctx(0, 10, b"s/a"),
        b"f10",
        &mut v2_at_q,
    )
    .unwrap();
    envelope::seal_v2_with_key(
        &ring,
        10,
        &nonces,
        fact_ctx(0, 11, b"s/a"),
        b"f11",
        &mut v2_after_q,
    )
    .unwrap();
    envelope::seal_v2_with_key(
        &ring,
        10,
        &nonces,
        reply_ctx(0, 9, b"s/a"),
        b"r9",
        &mut v2_reply_before,
    )
    .unwrap();
    envelope::seal_v2_with_key(
        &ring,
        10,
        &nonces,
        snap_ctx(0, 5),
        b"snap5",
        &mut v2_snap_before,
    )
    .unwrap();

    // v1 item under key 10.
    ring.set_current(10).unwrap();
    let mut v1_before = Vec::new();
    envelope::seal(&ring, &nonces, Kind::Fact, b"v1-f4", &mut v1_before).unwrap();
    // Cannot tombstone the current key.
    assert_eq!(
        ring.tombstone(10, pos(0, 10)),
        Err(TombstoneError::Current(10))
    );
    ring.set_current(1).unwrap();

    // Snapshot of references taken before tombstoning becomes stale.
    let mut stale_refs = ring.references();
    stale_refs.complete();

    // Lsn(0) is rejected.
    assert_eq!(
        ring.tombstone(10, pos(0, 0)),
        Err(TombstoneError::InvalidPosition(pos(0, 0)))
    );

    let q = pos(0, 10);
    ring.tombstone(10, q).unwrap();
    // Idempotent on exact same position, rejected on conflict.
    ring.tombstone(10, q).unwrap();
    assert_eq!(
        ring.tombstone(10, pos(0, 11)),
        Err(TombstoneError::Conflict {
            id: 10,
            existing: q,
            requested: pos(0, 11),
        })
    );
    // Already-absent key can also record a tombstone.
    ring.tombstone(77, pos(2, 50)).unwrap();

    assert!(!ring.contains(10));
    assert_eq!(ring.tombstone_of(10), Some(q));
    assert_eq!(ring.tombstone_count(), 2);
    assert_eq!(
        ring.tombstones().collect::<Vec<_>>(),
        vec![Tombstone::new(10, q), Tombstone::new(77, pos(2, 50))]
    );
    assert_eq!(ring.lookup_state(1), KeyState::Active(Algorithm::Aes256Gcm));
    assert_eq!(ring.lookup_state(10), KeyState::Erased { by: q });
    assert_eq!(ring.lookup_state(999), KeyState::Missing);

    // Tombstoned id can never be re-added.
    assert_eq!(
        ring.add(10, Algorithm::Aes256Gcm, &KEY_SCOPE),
        Err(KeyError::Duplicate(10))
    );
    // Stale References invalidated.
    ring.add(20, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    assert_eq!(ring.retire(20, &stale_refs), Err(RetireError::Stale(20)));

    // Sealing with a tombstoned key fails before drawing a nonce.
    let before_drawn = nonces.drawn();
    let mut out = b"untouched".to_vec();
    assert_eq!(
        envelope::seal_v2_with_key(&ring, 10, &nonces, fact_ctx(0, 12, b"s/a"), b"x", &mut out),
        Err(SealV2Error::KeyErased { id: 10, by: q })
    );
    assert_eq!(nonces.drawn(), before_drawn);
    assert_eq!(out, b"untouched");

    // p < q on same partition -> Erased { by: q } (both v2 and v1, fact and reply).
    assert_eq!(
        envelope::open_v2(&ring, fact_ctx(0, 5, b"s/a"), &v2_before),
        Ok(DecodeOutcome::Erased { by: q })
    );
    assert_eq!(
        envelope::open_with_context(&ring, fact_ctx(0, 4, b"s/a"), &v1_before),
        Ok(DecodeOutcome::Erased { by: q })
    );
    assert_eq!(
        envelope::open_v2(&ring, reply_ctx(0, 9, b"s/a"), &v2_reply_before),
        Ok(DecodeOutcome::Erased { by: q })
    );

    // p == q -> InvalidErasure.
    assert_eq!(
        envelope::open_v2(&ring, fact_ctx(0, 10, b"s/a"), &v2_at_q),
        Err(OpenV2Error::InvalidErasure {
            id: 10,
            item: pos(0, 10),
            erased_by: q,
        })
    );
    // p > q -> InvalidErasure.
    assert_eq!(
        envelope::open_v2(&ring, fact_ctx(0, 11, b"s/a"), &v2_after_q),
        Err(OpenV2Error::InvalidErasure {
            id: 10,
            item: pos(0, 11),
            erased_by: q,
        })
    );
    // Cross-partition tombstone rejected even when item.lsn < q.lsn.
    assert_eq!(
        envelope::open_v2(&ring, fact_ctx(1, 3, b"s/a"), &v2_before),
        Err(OpenV2Error::InvalidErasure {
            id: 10,
            item: pos(1, 3),
            erased_by: q,
        })
    );
    // Snapshot referencing a tombstoned key is always rejected.
    assert_eq!(
        envelope::open_snapshot_with_context(
            &ring,
            SnapshotCtx::new(0, pos(0, 5)),
            &v2_snap_before
        ),
        Err(OpenV2Error::InvalidErasure {
            id: 10,
            item: pos(0, 5),
            erased_by: q,
        })
    );
    // CodecError conversion preserves readable text.
    let cerr: CodecError = OpenV2Error::InvalidErasure {
        id: 10,
        item: pos(0, 10),
        erased_by: q,
    }
    .into();
    assert!(cerr.0.contains("tombstone"));
}

#[test]
fn custom_key_store_with_seal_key_supports_tombstones() {
    struct MapStore {
        current: u32,
        active: BTreeMap<u32, SealKey>,
        erased: BTreeMap<u32, Position>,
    }
    impl KeyStore for MapStore {
        fn lookup(&self, id: u32) -> KeyLookup<'_> {
            if let Some(k) = self.active.get(&id) {
                KeyLookup::Key(k.key_ref())
            } else if let Some(&by) = self.erased.get(&id) {
                KeyLookup::Erased { by }
            } else {
                KeyLookup::Missing
            }
        }
        fn current_id(&self) -> u32 {
            self.current
        }
    }

    let deploy = SealKey::new(Algorithm::Aes256Gcm, &KEY_DEPLOY).unwrap();
    let scope = SealKey::new(Algorithm::ChaCha20Poly1305, &KEY_SCOPE).unwrap();
    assert_eq!(scope.algorithm(), Algorithm::ChaCha20Poly1305);
    assert!(!format!("{scope:?}").contains("99"));
    assert_eq!(
        SealKey::new(Algorithm::Aes256Gcm, &[0u8; 16]).err(),
        Some(KeyError::KeyLength)
    );

    let mut store = MapStore {
        current: 1,
        active: BTreeMap::from([(1, deploy), (500, scope)]),
        erased: BTreeMap::new(),
    };
    let nonces = CountingNonces::seq(4);
    let mut sealed = Vec::new();
    envelope::seal_v2_with_key(
        &store,
        500,
        &nonces,
        fact_ctx(0, 2, b"t/1"),
        b"secret",
        &mut sealed,
    )
    .unwrap();
    assert_eq!(store.tombstone_of(500), None);

    store.active.remove(&500);
    store.erased.insert(500, pos(0, 8));
    assert_eq!(store.tombstone_of(500), Some(pos(0, 8)));
    assert_eq!(
        envelope::open_v2(&store, fact_ctx(0, 2, b"t/1"), &sealed),
        Ok(DecodeOutcome::Erased { by: pos(0, 8) })
    );
    assert_eq!(
        envelope::open_v2(&store, fact_ctx(0, 8, b"t/1"), &sealed),
        Err(OpenV2Error::InvalidErasure {
            id: 500,
            item: pos(0, 8),
            erased_by: pos(0, 8),
        })
    );
}

#[test]
fn non_self_destroying_key_rule_holds_across_all_three_deployment_modes() {
    let q = pos(0, 10);
    let nonces = CountingNonces::seq(32);

    // Helper storing a fact according to KeyChoice.
    let encode_item =
        |ring: &KeyRing, choice: KeyChoice, ctx: AadContext<'_>, plain: &[u8]| match choice {
            KeyChoice::Plain => (false, plain.to_vec()),
            KeyChoice::Key(id) => {
                let mut out = Vec::new();
                envelope::seal_v2_with_key(ring, id, &nonces, ctx, plain, &mut out).unwrap();
                (true, out)
            }
            _ => unreachable!(),
        };

    // Mode A1 (partial-scope with deployment key), Mode A2 (partial-scope plain erasure),
    // Mode B (all-scope with deployment key), Mode C (unsealed).
    let cases = [
        (
            SealMode::PartialScope {
                deployment_key: Some(1),
            },
            Some(10),
            KeyChoice::Key(10),
            KeyChoice::Key(1),
        ),
        (
            SealMode::PartialScope {
                deployment_key: None,
            },
            Some(10),
            KeyChoice::Key(10),
            KeyChoice::Plain,
        ),
        (
            SealMode::PartialScope {
                deployment_key: None,
            },
            None,
            KeyChoice::Plain,
            KeyChoice::Plain,
        ),
        (
            SealMode::AllScope { deployment_key: 1 },
            Some(10),
            KeyChoice::Key(10),
            KeyChoice::Key(1),
        ),
        (
            SealMode::Unsealed,
            Some(10),
            KeyChoice::Plain,
            KeyChoice::Plain,
        ),
    ];

    for (mode, scope_key, expect_local, expect_erasure) in cases {
        let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_DEPLOY).unwrap();
        ring.add(10, Algorithm::ChaCha20Poly1305, &KEY_SCOPE)
            .unwrap();

        let local_choice = scope::choose_fact_key(mode, scope_key, FactRole::ScopeLocal).unwrap();
        let erase_choice = scope::choose_fact_key(
            mode,
            scope_key,
            FactRole::Erasure {
                erased_scope_key: scope_key,
            },
        )
        .unwrap();
        assert_eq!(local_choice, expect_local, "mode={mode:?}");
        assert_eq!(erase_choice, expect_erasure, "mode={mode:?}");
        scope::reject_self_destroying_key(erase_choice, scope_key).unwrap();

        let (local_sealed, local_bytes) = encode_item(
            &ring,
            local_choice,
            fact_ctx(0, 5, b"acme/u1"),
            b"user-data",
        );
        let (erase_sealed, erase_bytes) = encode_item(
            &ring,
            erase_choice,
            fact_ctx(0, 10, b"acme/u1"),
            b"erase:acme",
        );

        // Destroy scope key 10 at q = Lsn(10).
        ring.tombstone(10, q).unwrap();

        if local_sealed {
            assert_eq!(
                envelope::open_v2(&ring, fact_ctx(0, 5, b"acme/u1"), &local_bytes),
                Ok(DecodeOutcome::Erased { by: q })
            );
        } else {
            assert_eq!(local_bytes, b"user-data");
        }
        // Record q's erasure fact remains readable in every mode.
        if erase_sealed {
            assert_eq!(
                envelope::open_v2(&ring, fact_ctx(0, 10, b"acme/u1"), &erase_bytes),
                Ok(DecodeOutcome::Value(b"erase:acme".to_vec()))
            );
        } else {
            assert_eq!(erase_bytes, b"erase:acme");
        }
    }

    // Cross-scope facts use deployment key in AllScope and PartialScope(Some), plain otherwise.
    assert_eq!(
        scope::choose_fact_key(
            SealMode::AllScope { deployment_key: 1 },
            Some(10),
            FactRole::CrossScope
        ),
        Ok(KeyChoice::Key(1))
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::PartialScope {
                deployment_key: None
            },
            Some(10),
            FactRole::CrossScope
        ),
        Ok(KeyChoice::Plain)
    );

    // Refusal guards.
    assert_eq!(
        scope::choose_fact_key(
            SealMode::AllScope { deployment_key: 1 },
            None,
            FactRole::ScopeLocal
        ),
        Err(GuardError::MissingScopeKey)
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::AllScope { deployment_key: 10 },
            Some(10),
            FactRole::ScopeLocal
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::PartialScope {
                deployment_key: Some(10)
            },
            Some(10),
            FactRole::ScopeLocal
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::AllScope { deployment_key: 10 },
            Some(10),
            FactRole::CrossScope
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::PartialScope {
                deployment_key: Some(10)
            },
            Some(10),
            FactRole::CrossScope
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::AllScope { deployment_key: 10 },
            Some(10),
            FactRole::Erasure {
                erased_scope_key: Some(10)
            }
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::choose_fact_key(
            SealMode::PartialScope {
                deployment_key: Some(10)
            },
            Some(10),
            FactRole::Erasure {
                erased_scope_key: Some(10)
            }
        ),
        Err(GuardError::DeploymentKeyMatchesScope { key_id: 10 })
    );
    assert_eq!(
        scope::reject_self_destroying_key(KeyChoice::Key(10), Some(10)),
        Err(GuardError::SelfDestroyingKey { key_id: 10 })
    );
    assert_eq!(
        scope::reject_self_destroying_placement(b"acme/eu", b"acme/eu"),
        Err(GuardError::SelfDestroyingScope)
    );
    assert!(scope::reject_self_destroying_placement(b"acme/eu", b"acme/us").is_ok());
}

struct DummyApp;

impl App for DummyApp {
    type Command = ();
    type Query = ();
    type Fact = Vec<u8>;
    type Reply = Vec<u8>;
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _: PartitionId) {}
    fn decide(
        &self,
        _: &(),
        _: &(),
        _: &DecideCtx<'_>,
        _: &mut Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, ()> {
        Ok(Vec::new())
    }
    fn apply(&self, _: &mut (), _: &Vec<u8>, _: &mut ApplyCtx<'_>) {}
    fn query(&self, _: &(), _: &(), _: &QueryCtx<'_>) {}
    fn encode_fact(&self, f: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(f);
    }
    fn decode_fact(
        &self,
        b: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(b.to_vec()))
    }
    fn encode_reply(&self, r: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(r);
    }
    fn decode_reply(
        &self,
        b: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(b.to_vec()))
    }
}

#[test]
fn references_count_any_and_sealed_wrapper_v2_methods_work() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_DEPLOY).unwrap();
    let nonces = CountingNonces::seq(16);
    let mut v1_fact = Vec::new();
    envelope::seal(&ring, &nonces, Kind::Fact, b"old", &mut v1_fact).unwrap();
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &KEY_SCOPE)
        .unwrap();

    let mut v2_fact = Vec::new();
    let mut v2_reply = Vec::new();
    envelope::seal_v2(&ring, &nonces, fact_ctx(0, 2, b"k"), b"new", &mut v2_fact).unwrap();
    envelope::seal_v2(&ring, &nonces, reply_ctx(0, 2, b"k"), b"rep", &mut v2_reply).unwrap();

    let mut raw_rec = Vec::new();
    let mut w = RecordWriter::begin(
        &mut raw_rec,
        Timestamp(1),
        Some(IdemKey(1)),
        None,
        b"k",
        &v2_reply,
    );
    w.fact(|out| out.extend_from_slice(&v1_fact));
    w.fact(|out| out.extend_from_slice(&v2_fact));
    assert_eq!(w.finish(), 2);
    let view = RecordView::parse(&raw_rec).unwrap();

    // Legacy count treats v2 as unread (`other`); count_record_any counts both v1 and v2.
    let mut legacy = ring.references();
    legacy.count_record(&view);
    assert_eq!(legacy.of(1), 1);
    assert_eq!(legacy.of(2), 0);
    assert_eq!(legacy.other(), 2);

    let mut both = ring.references();
    both.count_record_any(&view);
    both.complete();
    assert_eq!(both.of(1), 1);
    assert_eq!(both.of(2), 2);
    assert_eq!(both.erased(), 0);
    assert_eq!(both.other(), 0);
    assert_eq!(
        ring.clone().retire(1, &both),
        Err(RetireError::Referenced { id: 1, count: 1 })
    );

    // Tombstoned keys counted via count_any go into `erased()` rather than
    // `other()`, so archived erased items do not block retiring an unrelated key.
    let mut ring_tomb = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_DEPLOY).unwrap();
    ring_tomb
        .add(10, Algorithm::ChaCha20Poly1305, &KEY_SCOPE)
        .unwrap();
    let mut erased_fact = Vec::new();
    envelope::seal_v2_with_key(
        &ring_tomb,
        10,
        &nonces,
        fact_ctx(0, 3, b"k"),
        b"erased",
        &mut erased_fact,
    )
    .unwrap();
    ring_tomb
        .rotate(2, Algorithm::Aes256Gcm, &KEY_BYTES)
        .unwrap();
    ring_tomb.tombstone(10, pos(0, 10)).unwrap();
    let mut active_fact = Vec::new();
    envelope::seal_v2(
        &ring_tomb,
        &nonces,
        fact_ctx(0, 11, b"k"),
        b"live",
        &mut active_fact,
    )
    .unwrap();
    let mut refs_tomb = ring_tomb.references();
    refs_tomb.count_any(&erased_fact);
    refs_tomb.count_any(&active_fact);
    refs_tomb.complete();
    assert_eq!(refs_tomb.of(1), 0);
    assert_eq!(refs_tomb.of(2), 1);
    assert_eq!(refs_tomb.erased(), 1);
    assert_eq!(refs_tomb.other(), 0);
    assert_eq!(ring_tomb.retire(1, &refs_tomb), Ok(()));
    assert!(!ring_tomb.contains(1));

    // `Sealed::with_nonces` convenience methods.
    let wrapped = Sealed::with_nonces(DummyApp, ring, CountingNonces::seq(16));
    let cctx = CodecCtx::new(5, b"tenant/a", pos(5, 77));
    let sctx = SnapshotCtx::new(5, pos(5, 77));
    let mut sf = Vec::new();
    let mut sr = Vec::new();
    let mut ss = Vec::new();
    wrapped.seal_fact_v2(cctx, b"f", &mut sf).unwrap();
    wrapped.seal_reply_v2(cctx, b"r", &mut sr).unwrap();
    wrapped.seal_snapshot_v2(sctx, b"s", &mut ss).unwrap();
    assert_eq!(
        wrapped.open_fact_with_context(cctx, &sf).unwrap(),
        DecodeOutcome::Value(b"f".to_vec())
    );
    assert_eq!(
        wrapped.open_reply_with_context(cctx, &sr).unwrap(),
        DecodeOutcome::Value(b"r".to_vec())
    );
    assert_eq!(wrapped.open_snapshot_with_context(sctx, &ss).unwrap(), b"s");
    assert_eq!(
        wrapped.open_snapshot_with_context(SnapshotCtx::new(6, pos(6, 77)), &ss),
        Err(OpenV2Error::Authentication)
    );
}

#[test]
fn v3_record_tamper_duplicate_swap_and_drop_fail_authentication() {
    use zr_base::crc::crc32c;

    let build_framed_record = |facts: &[&[u8]]| -> Vec<u8> {
        let mut raw = Vec::new();
        let mut w = RecordWriter::begin(
            &mut raw,
            Timestamp(42),
            Some(IdemKey(9)),
            None,
            b"acme/multi",
            b"",
        );
        for fact in facts {
            w.fact(|out| out.extend_from_slice(fact));
        }
        assert_eq!(w.finish(), facts.len() as u32);
        // Append a recomputed CRC-32C trailer simulating a rewritten WAL frame.
        let crc = crc32c(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());
        raw
    };

    let decode_all = |app: &Sealed<DummyApp, CountingNonces>,
                      framed: &[u8]|
     -> Result<Vec<Vec<u8>>, CodecError> {
        let body = &framed[..framed.len() - 4];
        let stored_crc = u32::from_le_bytes(framed[framed.len() - 4..].try_into().unwrap());
        assert_eq!(crc32c(body), stored_crc, "recomputed record CRC must match");
        let view = RecordView::parse(body)?;
        let base_ctx = CodecCtx::new(3, view.key, pos(3, 55));
        let count = view.fact_count();
        let mut out = Vec::with_capacity(count as usize);
        for (i, fact_bytes) in view.facts().enumerate() {
            let fact_ctx = base_ctx.with_fact_position(i as u32, count);
            match app.decode_fact(fact_bytes, &fact_ctx)? {
                DecodeOutcome::Value(plain) => out.push(plain),
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        Ok(out)
    };

    for alg in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let ring = KeyRing::new(1, alg, &KEY_BYTES).unwrap();
        let app = Sealed::with_nonces(DummyApp, ring.clone(), CountingNonces::seq(32));
        let base_ctx = CodecCtx::new(3, b"acme/multi", pos(3, 55));
        let originals = [
            b"alpha".as_slice(),
            b"bravo".as_slice(),
            b"charlie".as_slice(),
        ];
        let mut sealed_facts = Vec::new();
        for (i, plain) in originals.iter().enumerate() {
            let mut out = Vec::new();
            let ctx = base_ctx.with_fact_position(i as u32, originals.len() as u32);
            app.encode_fact(&plain.to_vec(), &ctx, &mut out);
            assert_eq!(out[0], VERSION_V3);
            assert_eq!(envelope::header(&out).unwrap().version, VERSION_V3);
            assert_eq!(envelope::key_id_any(&out), Some(1));
            assert_eq!(envelope::key_id(&out), None);
            // Strict open_v2 rejects v3; open_v3 rejects mismatched fact position.
            assert_eq!(
                envelope::open_v2(&ring, AadContext::Fact(ctx), &out),
                Err(OpenV2Error::Version(VERSION_V3))
            );
            assert_eq!(
                envelope::open_v3(
                    &ring,
                    AadContext::Fact(base_ctx.with_fact_position(3, 3)),
                    &out
                ),
                Err(OpenV2Error::Context(ContextError::InvalidFactPosition {
                    index: 3,
                    count: 3,
                }))
            );
            sealed_facts.push(out);
        }

        // Authentic record decodes all three facts in order.
        let good = build_framed_record(&[&sealed_facts[0], &sealed_facts[1], &sealed_facts[2]]);
        assert_eq!(
            decode_all(&app, &good).unwrap(),
            vec![b"alpha".to_vec(), b"bravo".to_vec(), b"charlie".to_vec()]
        );

        // (1) Duplicate sealed fact inside the record with recomputed length and CRC-32C.
        let dup = build_framed_record(&[
            &sealed_facts[0],
            &sealed_facts[1],
            &sealed_facts[1],
            &sealed_facts[2],
        ]);
        let err = decode_all(&app, &dup).unwrap_err();
        assert!(err.0.contains("failed authentication"), "{err}");

        // (2) Swap two sealed facts inside the record with recomputed length and CRC-32C.
        let swapped = build_framed_record(&[&sealed_facts[1], &sealed_facts[0], &sealed_facts[2]]);
        let err = decode_all(&app, &swapped).unwrap_err();
        assert!(err.0.contains("failed authentication"), "{err}");

        // (3) Drop one sealed fact from the record with recomputed length and CRC-32C.
        let dropped = build_framed_record(&[&sealed_facts[0], &sealed_facts[2]]);
        let err = decode_all(&app, &dropped).unwrap_err();
        assert!(err.0.contains("failed authentication"), "{err}");

        // v3 AAD encoding matches documented layout; open_v3 rejects v2.
        let mut aad_v3 = Vec::new();
        let fctx = base_ctx.with_fact_position(1, 3);
        envelope::encode_aad_v3(AadContext::Fact(fctx), 1, &mut aad_v3).unwrap();
        assert!(aad_v3.starts_with(envelope::DOMAIN_FACT_V3));
        let mut v2 = Vec::new();
        envelope::seal_v2(
            &ring,
            &CountingNonces::seq(2),
            AadContext::Fact(fctx),
            b"x",
            &mut v2,
        )
        .unwrap();
        assert_eq!(
            envelope::open_v3(&ring, AadContext::Fact(fctx), &v2),
            Err(OpenV2Error::Version(VERSION_V2))
        );
    }
}

#[test]
fn v1_cutoffs_and_strict_mode_are_enforced_without_decryptor_bypass() {
    use zero_rs_seal::KeyRingPayloadDecryptor;
    use zr_base::{NamespaceId, PayloadDecryptor};

    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    let nonces = CountingNonces::seq(8);
    let mut v1_fact = Vec::new();
    envelope::seal(&ring, &nonces, Kind::Fact, b"legacy-fact", &mut v1_fact).unwrap();

    // Configure per-key/per-partition cutoff: key 1 allows v1 on partition 2 through LSN 10.
    ring.set_v1_cutoff(1, 2, Lsn(10));
    assert_eq!(ring.v1_cutoff(1, 2), Some(Lsn(10)));
    assert_eq!(ring.v1_cutoff(1, 3), None);
    assert!(ring.allows_v1(1, pos(2, 10)));
    assert!(!ring.allows_v1(1, pos(2, 11)));
    assert!(!ring.allows_v1(1, pos(3, 1)));

    // Opens at lsn <= cutoff on partition 2.
    assert_eq!(
        envelope::open_with_context(&ring, fact_ctx(2, 10, b"k"), &v1_fact),
        Ok(DecodeOutcome::Value(b"legacy-fact".to_vec()))
    );
    // Refused with OpenV2Error::Version(1) at lsn > cutoff and on other partitions.
    assert_eq!(
        envelope::open_with_context(&ring, fact_ctx(2, 11, b"k"), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );
    assert_eq!(
        envelope::open_with_context(&ring, fact_ctx(3, 1, b"k"), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );

    // KeyRingPayloadDecryptor must NOT fall back to context-free envelope::open!
    let dec = KeyRingPayloadDecryptor::for_partition(ring.clone(), 2);
    assert!(
        dec.decrypt_fact_outcome(10, NamespaceId::new(0), b"k", 0, 1, &v1_fact)
            .is_ok()
    );
    let err = dec
        .decrypt_fact_outcome(11, NamespaceId::new(0), b"k", 0, 1, &v1_fact)
        .unwrap_err();
    assert!(err.contains("version 1"), "{err}");

    // Cutoff policy survives tombstoning: disallowed v1 returns Version(1) even when key is erased.
    let mut tomb_ring = ring.clone();
    tomb_ring
        .rotate(2, Algorithm::ChaCha20Poly1305, &KEY_SCOPE)
        .unwrap();
    tomb_ring.tombstone(1, pos(2, 20)).unwrap();
    assert_eq!(
        envelope::open_with_context(&tomb_ring, fact_ctx(2, 10, b"k"), &v1_fact),
        Ok(DecodeOutcome::Erased { by: pos(2, 20) })
    );
    assert_eq!(
        envelope::open_with_context(&tomb_ring, fact_ctx(2, 11, b"k"), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );

    // forbid_key_v1 blocks key 1 everywhere.
    let mut key_forbidden = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    key_forbidden.forbid_key_v1(1);
    assert_eq!(
        envelope::open_with_context(&key_forbidden, fact_ctx(2, 1, b"k"), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );

    // Strict ring / Sealed::seeded_by_os_strict / Sealed::with_nonces_strict refuse v1 everywhere.
    let strict_ring = KeyRing::new_strict(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap();
    assert_eq!(
        envelope::open_with_context(&strict_ring, fact_ctx(0, 1, b"k"), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );
    let strict_app = Sealed::seeded_by_os_strict(
        DummyApp,
        KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap(),
    )
    .unwrap();
    assert_eq!(
        strict_app.open_fact_with_context(CodecCtx::new(0, b"k", pos(0, 1)), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );
    let strict_nonces = Sealed::with_nonces_strict(
        DummyApp,
        KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_BYTES).unwrap(),
        CountingNonces::seq(4),
    );
    assert_eq!(
        strict_nonces.open_fact_with_context(CodecCtx::new(0, b"k", pos(0, 1)), &v1_fact),
        Err(OpenV2Error::Version(VERSION))
    );
    let strict_dec = KeyRingPayloadDecryptor::for_partition(strict_ring, 0);
    assert!(
        strict_dec
            .decrypt_fact_outcome(1, NamespaceId::new(0), b"k", 0, 1, &v1_fact)
            .is_err()
    );
}
