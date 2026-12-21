//! What `Sealed` stores: round trips, and everything that must not open.

mod common;

use std::sync::Arc;

use common::{Bare, Fact, Ledger, Reply, State};
use zero_rs_seal::envelope::{self, HEADER_LEN, OVERHEAD, TAG_LEN};
use zero_rs_seal::{
    Algorithm, CounterNonces, KeyRing, Kind, NONCE_LEN, NonceSource, OpenError, OpenV2Error,
    SealError, Sealed,
};
use zr_base::Rng;
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{App, CodecCtx, DecodeOutcome, IdemKey, Lsn, Position, SnapshotCtx, Timestamp};

const KEY_A: [u8; 32] = [0xA1; 32];
const KEY_B: [u8; 32] = [0xB2; 32];
const SEED: [u8; NONCE_LEN] = [0x5E; NONCE_LEN];
const ALGORITHMS: [Algorithm; 2] = [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305];
const KINDS: [Kind; 3] = [Kind::Fact, Kind::Reply, Kind::Snapshot];

fn ring(algorithm: Algorithm) -> KeyRing {
    KeyRing::new(1, algorithm, &KEY_A).unwrap()
}

fn sealed(algorithm: Algorithm) -> Sealed<Ledger> {
    Sealed::new(Ledger::new(), ring(algorithm), SEED)
}

fn deposit(amount: u64, note: &[u8]) -> Fact {
    Fact::Deposited {
        amount,
        note: note.to_vec(),
    }
}

fn state() -> State {
    State {
        partition: 3,
        balance: 1_234,
        facts: 17,
        last_note: b"a note that should stay private".to_vec(),
    }
}

fn fctx() -> CodecCtx<'static> {
    CodecCtx::new(
        3,
        b"account-1",
        Position {
            partition: 3,
            lsn: Lsn(9),
        },
    )
}

fn sctx() -> SnapshotCtx {
    SnapshotCtx::new(
        3,
        Position {
            partition: 3,
            lsn: Lsn(9),
        },
    )
}

fn open_kind<A: App, N: NonceSource>(
    app: &Sealed<A, N>,
    kind: Kind,
    bytes: &[u8],
) -> Result<Vec<u8>, OpenV2Error> {
    let outcome = match kind {
        Kind::Fact => app.open_fact_with_context(fctx(), bytes)?,
        Kind::Reply => app.open_reply_with_context(fctx(), bytes)?,
        Kind::Snapshot => return app.open_snapshot_with_context(sctx(), bytes),
    };
    match outcome {
        DecodeOutcome::Value(plain) => Ok(plain),
        _ => panic!("unexpected erasure"),
    }
}

/// The bytes `encode_fact` appends.
fn fact_bytes<A: App, N: NonceSource>(app: &Sealed<A, N>, fact: &A::Fact) -> Vec<u8> {
    let mut out = Vec::new();
    app.encode_fact(fact, &fctx(), &mut out);
    out
}

/// The bytes `encode_reply` appends.
fn reply_bytes<A: App, N: NonceSource>(app: &Sealed<A, N>, reply: &A::Reply) -> Vec<u8> {
    let mut out = Vec::new();
    app.encode_reply(reply, &fctx(), &mut out);
    out
}

/// The bytes `snapshot` appends.
fn snapshot_bytes<A: App, N: NonceSource>(app: &Sealed<A, N>, state: &A::State) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(app.snapshot(state, sctx(), &mut out));
    out
}

/// One sealed item of each kind from the ledger.
fn one_of_each(app: &Sealed<Ledger>) -> [(Kind, Vec<u8>); 3] {
    [
        (
            Kind::Fact,
            fact_bytes(app, &deposit(5, b"for the roof fund")),
        ),
        (Kind::Reply, reply_bytes(app, &Reply { balance: 99 })),
        (Kind::Snapshot, snapshot_bytes(app, &state())),
    ]
}

/// Whether the application's decoder for `kind` accepts `bytes`.
fn decodes(app: &Sealed<Ledger>, kind: Kind, bytes: &[u8]) -> bool {
    match kind {
        Kind::Fact => app.decode_fact(bytes, &fctx()).is_ok(),
        Kind::Reply => app.decode_reply(bytes, &fctx()).is_ok(),
        Kind::Snapshot => app.restore(bytes, sctx()).is_ok(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn facts_round_trip() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let big = vec![0x77u8; 1 << 20];
        let facts = [
            deposit(5, b"for the roof fund"),
            deposit(u64::MAX, b""),
            deposit(1, &[0x00, 0xFF, 0x1F, 0x80]),
            deposit(2, &big),
            Fact::Marked(9),
        ];
        for fact in &facts {
            let mut plain = Vec::new();
            app.inner().encode_fact(fact, &fctx(), &mut plain);

            let bytes = fact_bytes(&app, fact);
            assert_eq!(bytes.len(), plain.len() + OVERHEAD);
            assert_eq!(
                app.decode_fact(&bytes, &fctx()).unwrap(),
                DecodeOutcome::Value(fact.clone())
            );
            assert_eq!(open_kind(&app, Kind::Fact, &bytes).unwrap(), plain);
        }
    }
}

#[test]
fn an_application_can_be_seeded_by_the_system() {
    for algorithm in ALGORITHMS {
        let a = Sealed::seeded_by_os(Ledger::new(), ring(algorithm)).unwrap();
        let b = Sealed::seeded_by_os(Ledger::new(), ring(algorithm)).unwrap();
        let fact = deposit(5, b"for the roof fund");
        let (from_a, from_b) = (fact_bytes(&a, &fact), fact_bytes(&b, &fact));
        // Two starts seal the same fact under different nonces, and each
        // opens what the other sealed.
        assert_ne!(from_a, from_b);
        assert_eq!(
            b.decode_fact(&from_a, &fctx()).unwrap(),
            DecodeOutcome::Value(fact.clone())
        );
        assert_eq!(
            a.decode_fact(&from_b, &fctx()).unwrap(),
            DecodeOutcome::Value(fact)
        );
        assert_eq!(a.nonces().issued(), 1);
    }
}

#[test]
fn replies_round_trip() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        for balance in [0, 1, 99, u64::MAX] {
            let reply = Reply { balance };
            let bytes = reply_bytes(&app, &reply);
            assert_eq!(bytes.len(), 8 + OVERHEAD);
            assert_eq!(
                app.decode_reply(&bytes, &fctx()).unwrap(),
                DecodeOutcome::Value(reply)
            );
        }
    }
}

#[test]
fn snapshots_round_trip() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let state = state();
        let bytes = snapshot_bytes(&app, &state);
        assert_eq!(bytes.len(), 20 + state.last_note.len() + OVERHEAD);
        assert_eq!(app.restore(&bytes, sctx()).unwrap(), state);
        // Version-2 snapshots authenticate the partition and position before
        // handing plaintext to the wrapped application.
        let wrong_partition = SnapshotCtx::new(
            4,
            Position {
                partition: 4,
                lsn: Lsn(9),
            },
        );
        let error = app.restore(&bytes, wrong_partition).unwrap_err();
        assert_eq!(error.0, "sealed bytes failed authentication");

        // Legacy version-1 snapshots still open and reach the wrapped
        // application, which checks its own stored partition.
        let mut plain = Vec::new();
        assert!(app.inner().snapshot(&state, sctx(), &mut plain));
        let mut v1 = Vec::new();
        app.seal(Kind::Snapshot, &plain, &mut v1).unwrap();
        assert_eq!(app.restore(&v1, sctx()).unwrap(), state);
        let error = app.restore(&v1, wrong_partition).unwrap_err();
        assert_eq!(error.0, "bad snapshot partition");
    }
}

#[test]
fn an_empty_plaintext_round_trips() {
    for algorithm in ALGORITHMS {
        let app = Sealed::new(Bare, ring(algorithm), SEED);
        let bytes = reply_bytes(&app, &());
        assert_eq!(bytes.len(), OVERHEAD);
        assert_eq!(
            app.decode_reply(&bytes, &fctx()),
            Ok(DecodeOutcome::Value(()))
        );
        assert_eq!(open_kind(&app, Kind::Reply, &bytes).unwrap(), b"");
    }
}

#[test]
fn what_is_stored_does_not_show_the_plaintext() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let note = b"for the roof fund";
        let bytes = fact_bytes(&app, &deposit(5, note));
        assert!(!contains(&bytes, note));
        assert!(!contains(&bytes, &5u64.to_be_bytes()));

        let state = state();
        let bytes = snapshot_bytes(&app, &state);
        assert!(!contains(&bytes, &state.last_note));
        assert!(!contains(&bytes, &state.balance.to_be_bytes()));

        let bytes = reply_bytes(
            &app,
            &Reply {
                balance: 0x0102_0304_0506_0708,
            },
        );
        assert!(!contains(&bytes, &[1, 2, 3, 4, 5, 6, 7, 8]));
    }
}

#[test]
fn sealing_appends_to_a_buffer_that_already_holds_bytes() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let prefix = b"bytes of the record so far";

        let mut out = prefix.to_vec();
        app.encode_fact(&deposit(5, b"note"), &fctx(), &mut out);
        assert_eq!(&out[..prefix.len()], prefix);
        assert_eq!(
            app.decode_fact(&out[prefix.len()..], &fctx()).unwrap(),
            DecodeOutcome::Value(deposit(5, b"note"))
        );

        // Two facts one after the other, as in a record.
        let first_end = out.len();
        app.encode_fact(&Fact::Marked(4), &fctx(), &mut out);
        assert_eq!(
            app.decode_fact(&out[prefix.len()..first_end], &fctx())
                .unwrap(),
            DecodeOutcome::Value(deposit(5, b"note"))
        );
        assert_eq!(
            app.decode_fact(&out[first_end..], &fctx()).unwrap(),
            DecodeOutcome::Value(Fact::Marked(4))
        );

        let mut out = prefix.to_vec();
        app.encode_reply(&Reply { balance: 8 }, &fctx(), &mut out);
        assert_eq!(&out[..prefix.len()], prefix);
        assert_eq!(
            app.decode_reply(&out[prefix.len()..], &fctx()).unwrap(),
            DecodeOutcome::Value(Reply { balance: 8 })
        );

        let mut out = prefix.to_vec();
        assert!(app.snapshot(&state(), sctx(), &mut out));
        assert_eq!(&out[..prefix.len()], prefix);
        assert_eq!(app.restore(&out[prefix.len()..], sctx()).unwrap(), state());
    }
}

#[test]
fn a_whole_record_of_sealed_facts_reads_back() {
    let app = sealed(Algorithm::Aes256Gcm);
    let facts = [deposit(5, b"one"), Fact::Marked(2), deposit(7, b"")];
    let ctx = fctx();
    let reply = reply_bytes(&app, &Reply { balance: 12 });

    let mut payload = b"earlier records".to_vec();
    let start = payload.len();
    let mut writer = RecordWriter::begin(
        &mut payload,
        Timestamp(42),
        Some(IdemKey(7)),
        None,
        b"account-1",
        &reply,
    );
    for fact in &facts {
        writer.fact(|out| app.encode_fact(fact, &ctx, out));
    }
    assert_eq!(writer.finish(), 3);

    let view = RecordView::parse(&payload[start..]).unwrap();
    assert_eq!(view.key, b"account-1");
    assert_eq!(
        app.decode_reply(view.reply, &ctx).unwrap(),
        DecodeOutcome::Value(Reply { balance: 12 })
    );
    let read: Vec<Fact> = view
        .facts()
        .map(|bytes| match app.decode_fact(bytes, &ctx).unwrap() {
            DecodeOutcome::Value(fact) => fact,
            _ => panic!("unexpected erasure"),
        })
        .collect();
    assert_eq!(read, facts);
}

#[test]
fn an_application_without_snapshots_stays_without() {
    let app = Sealed::new(
        Ledger { snapshots: false },
        ring(Algorithm::Aes256Gcm),
        SEED,
    );
    let mut out = b"prefix".to_vec();
    assert!(!app.snapshot(&state(), sctx(), &mut out));
    assert_eq!(out, b"prefix");

    // The bare application never overrode `snapshot` at all.
    let app = Sealed::new(Bare, ring(Algorithm::Aes256Gcm), SEED);
    let mut out = Vec::new();
    assert!(!app.snapshot(&5, sctx(), &mut out));
    assert!(out.is_empty());
}

#[test]
fn equal_plaintexts_give_different_ciphertexts() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let fact = deposit(5, b"the very same deposit, twice over");
        let first = fact_bytes(&app, &fact);
        let second = fact_bytes(&app, &fact);
        assert_eq!(first.len(), second.len());
        // Same version and key, different nonce, ciphertext and tag.
        assert_eq!(first[..5], second[..5]);
        assert_ne!(first[5..HEADER_LEN], second[5..HEADER_LEN]);
        let body = HEADER_LEN..first.len() - TAG_LEN;
        assert_ne!(first[body.clone()], second[body.clone()]);
        assert_ne!(first[body.end..], second[body.end..]);
        // No run of sixteen bytes of ciphertext is shared.
        for window in first[body.clone()].windows(16) {
            assert!(!contains(&second[body.clone()], window));
        }
        assert_eq!(
            app.decode_fact(&first, &fctx()).unwrap(),
            DecodeOutcome::Value(fact.clone())
        );
        assert_eq!(
            app.decode_fact(&second, &fctx()).unwrap(),
            DecodeOutcome::Value(fact)
        );

        let state = state();
        assert_ne!(snapshot_bytes(&app, &state), snapshot_bytes(&app, &state));
        let reply = Reply { balance: 1 };
        assert_ne!(reply_bytes(&app, &reply), reply_bytes(&app, &reply));
    }
}

#[test]
fn every_sealed_item_takes_a_new_nonce() {
    let app = sealed(Algorithm::ChaCha20Poly1305);
    let mut nonces = std::collections::BTreeSet::new();
    for round in 0..500u64 {
        for (_, bytes) in one_of_each(&app) {
            assert!(
                nonces.insert(bytes[5..HEADER_LEN].to_vec()),
                "round {round}"
            );
        }
    }
    assert_eq!(app.nonces().issued(), 1_500);
}

#[test]
fn changing_any_bit_anywhere_fails() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        for (kind, bytes) in one_of_each(&app) {
            assert!(decodes(&app, kind, &bytes));
            for at in 0..bytes.len() {
                for bit in 0..8 {
                    let mut changed = bytes.clone();
                    changed[at] ^= 1 << bit;
                    assert!(
                        !decodes(&app, kind, &changed),
                        "{algorithm:?} {kind:?}: byte {at} bit {bit} changed and it still opened"
                    );
                    let expected = match at {
                        0 if matches!(changed[0], 1 | 2) => OpenV2Error::Authentication,
                        0 => OpenV2Error::Version(changed[0]),
                        1..=4 => OpenV2Error::UnknownKey(u32::from_be_bytes(
                            changed[1..5].try_into().unwrap(),
                        )),
                        _ => OpenV2Error::Authentication,
                    };
                    assert_eq!(open_kind(&app, kind, &changed), Err(expected));
                }
            }
        }
    }
}

#[test]
fn replacing_any_byte_with_any_value_fails() {
    let app = sealed(Algorithm::Aes256Gcm);
    let bytes = fact_bytes(&app, &deposit(5, b"note"));
    for at in 0..bytes.len() {
        for value in 0..=255u8 {
            if value == bytes[at] {
                continue;
            }
            let mut changed = bytes.clone();
            changed[at] = value;
            assert!(
                app.decode_fact(&changed, &fctx()).is_err(),
                "byte {at} set to {value}"
            );
        }
    }
}

#[test]
fn kinds_cannot_be_swapped() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        for (sealed_as, bytes) in one_of_each(&app) {
            for opened_as in KINDS {
                let result = open_kind(&app, opened_as, &bytes);
                if opened_as == sealed_as {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(
                        result,
                        Err(OpenV2Error::Authentication),
                        "{algorithm:?}: sealed as {sealed_as:?}, opened as {opened_as:?}"
                    );
                    assert!(!decodes(&app, opened_as, &bytes));
                }
            }
        }
    }
}

#[test]
fn a_reply_with_the_shape_of_a_fact_is_still_not_a_fact() {
    // Here the plaintexts are interchangeable: both are nine bytes the
    // other decoder would accept. Only the kind keeps them apart.
    let app = sealed(Algorithm::Aes256Gcm);
    let mut as_reply_v1 = Vec::new();
    app.seal(Kind::Reply, &[1, 0, 0, 0, 0, 0, 0, 0, 5], &mut as_reply_v1)
        .unwrap();
    assert!(app.decode_fact(&as_reply_v1, &fctx()).is_err());
    let mut as_fact_v1 = Vec::new();
    app.seal(Kind::Fact, &[1, 0, 0, 0, 0, 0, 0, 0, 5], &mut as_fact_v1)
        .unwrap();
    assert_eq!(
        app.decode_fact(&as_fact_v1, &fctx()).unwrap(),
        DecodeOutcome::Value(deposit(5, b""))
    );

    let mut as_reply_v2 = Vec::new();
    app.seal_reply_v2(fctx(), &[1, 0, 0, 0, 0, 0, 0, 0, 5], &mut as_reply_v2)
        .unwrap();
    assert!(app.decode_fact(&as_reply_v2, &fctx()).is_err());
    let mut as_fact_v2 = Vec::new();
    app.seal_fact_v2(fctx(), &[1, 0, 0, 0, 0, 0, 0, 0, 5], &mut as_fact_v2)
        .unwrap();
    assert_eq!(
        app.decode_fact(&as_fact_v2, &fctx()).unwrap(),
        DecodeOutcome::Value(deposit(5, b""))
    );
}

#[test]
fn rotation_keeps_old_items_readable() {
    let fact = deposit(5, b"sealed before the rotation");
    let state = state();

    // Before: one key.
    let before = Sealed::new(
        Ledger::new(),
        KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap(),
        [1; NONCE_LEN],
    );
    let old_fact = fact_bytes(&before, &fact);
    let old_reply = reply_bytes(&before, &Reply { balance: 5 });
    let old_snapshot = snapshot_bytes(&before, &state);
    assert_eq!(envelope::key_id_any(&old_fact), Some(1));

    // After a restart: the old key is kept, a new one of another cipher
    // seals.
    let mut keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    keys.rotate(2, Algorithm::ChaCha20Poly1305, &KEY_B).unwrap();
    let after = Sealed::new(Ledger::new(), keys, [2; NONCE_LEN]);
    assert_eq!(after.keys().current(), 2);

    assert_eq!(
        after.decode_fact(&old_fact, &fctx()).unwrap(),
        DecodeOutcome::Value(fact.clone())
    );
    assert_eq!(
        after.decode_reply(&old_reply, &fctx()).unwrap(),
        DecodeOutcome::Value(Reply { balance: 5 })
    );
    assert_eq!(after.restore(&old_snapshot, sctx()).unwrap(), state);

    let new_fact = fact_bytes(&after, &fact);
    assert_eq!(envelope::key_id_any(&new_fact), Some(2));
    assert_eq!(
        after.decode_fact(&new_fact, &fctx()).unwrap(),
        DecodeOutcome::Value(fact.clone())
    );
    // The process that only knows the old key cannot read the new item.
    assert_eq!(
        open_kind(&before, Kind::Fact, &new_fact),
        Err(OpenV2Error::UnknownKey(2))
    );

    // Later still: the old key is retired, and what it sealed is gone.
    let mut keys = after.keys().clone();
    keys.remove(1).unwrap();
    let later = Sealed::new(Ledger::new(), keys, [3; NONCE_LEN]);
    assert_eq!(
        later.decode_fact(&new_fact, &fctx()).unwrap(),
        DecodeOutcome::Value(fact)
    );
    assert_eq!(
        open_kind(&later, Kind::Fact, &old_fact),
        Err(OpenV2Error::UnknownKey(1))
    );
    let error = later.decode_fact(&old_fact, &fctx()).unwrap_err();
    assert_eq!(error.0, "sealed with key 1, which is not held");
    assert!(later.restore(&old_snapshot, sctx()).is_err());
}

#[test]
fn a_key_added_but_not_current_only_opens() {
    let mut keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    keys.add(2, Algorithm::Aes256Gcm, &KEY_B).unwrap();
    let app = Sealed::new(Ledger::new(), keys, SEED);
    assert_eq!(
        envelope::key_id_any(&fact_bytes(&app, &Fact::Marked(1))),
        Some(1)
    );

    let other = Sealed::new(
        Ledger::new(),
        KeyRing::new(2, Algorithm::Aes256Gcm, &KEY_B).unwrap(),
        [9; NONCE_LEN],
    );
    let theirs = fact_bytes(&other, &Fact::Marked(7));
    assert_eq!(
        app.decode_fact(&theirs, &fctx()).unwrap(),
        DecodeOutcome::Value(Fact::Marked(7))
    );
}

#[test]
fn an_unknown_key_id_fails() {
    let writer = Sealed::new(
        Ledger::new(),
        KeyRing::new(9, Algorithm::Aes256Gcm, &KEY_A).unwrap(),
        SEED,
    );
    let reader = sealed(Algorithm::Aes256Gcm);
    for (kind, bytes) in one_of_each(&writer) {
        assert_eq!(
            open_kind(&reader, kind, &bytes),
            Err(OpenV2Error::UnknownKey(9))
        );
        assert!(!decodes(&reader, kind, &bytes));
    }
}

#[test]
fn the_right_id_with_the_wrong_key_fails() {
    let writer = sealed(Algorithm::Aes256Gcm);
    let wrong_key = Sealed::new(
        Ledger::new(),
        KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_B).unwrap(),
        SEED,
    );
    let wrong_cipher = Sealed::new(
        Ledger::new(),
        KeyRing::new(1, Algorithm::ChaCha20Poly1305, &KEY_A).unwrap(),
        SEED,
    );
    for (kind, bytes) in one_of_each(&writer) {
        assert_eq!(
            open_kind(&wrong_key, kind, &bytes),
            Err(OpenV2Error::Authentication)
        );
        assert_eq!(
            open_kind(&wrong_cipher, kind, &bytes),
            Err(OpenV2Error::Authentication)
        );
    }
}

#[test]
fn an_item_relabelled_with_another_key_id_fails_even_if_the_key_is_the_same() {
    // Two ids for the very same key and cipher. The id is part of what is
    // authenticated, so moving an item from one to the other still fails.
    let mut keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    keys.add(3, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let app = Sealed::new(Ledger::new(), keys, SEED);
    let mut bytes = fact_bytes(&app, &deposit(5, b"note"));
    assert_eq!(envelope::key_id_any(&bytes), Some(1));
    bytes[4] = 3;
    assert_eq!(envelope::key_id_any(&bytes), Some(3));
    assert_eq!(
        open_kind(&app, Kind::Fact, &bytes),
        Err(OpenV2Error::Authentication)
    );
}

#[test]
fn every_truncation_fails() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        for (kind, bytes) in one_of_each(&app) {
            for cut in 0..bytes.len() {
                assert!(
                    !decodes(&app, kind, &bytes[..cut]),
                    "{algorithm:?} {kind:?}: the first {cut} bytes opened"
                );
                assert!(
                    !decodes(&app, kind, &bytes[bytes.len() - cut..]),
                    "{algorithm:?} {kind:?}: the last {cut} bytes opened"
                );
                let expected = if cut < OVERHEAD {
                    OpenV2Error::TooShort
                } else {
                    OpenV2Error::Authentication
                };
                assert_eq!(open_kind(&app, kind, &bytes[..cut]), Err(expected));
            }
            // A byte missing from the middle.
            for gap in 0..bytes.len() {
                let mut shorter = bytes.clone();
                shorter.remove(gap);
                assert!(!decodes(&app, kind, &shorter));
            }
        }
    }
}

#[test]
fn anything_added_fails() {
    let app = sealed(Algorithm::Aes256Gcm);
    for (kind, bytes) in one_of_each(&app) {
        for extra in [0x00, 0x01, 0xFF] {
            let mut longer = bytes.clone();
            longer.push(extra);
            assert_eq!(
                open_kind(&app, kind, &longer),
                Err(OpenV2Error::Authentication)
            );
            let mut longer = vec![extra];
            longer.extend_from_slice(&bytes);
            assert!(open_kind(&app, kind, &longer).is_err());
        }
        let mut doubled = bytes.clone();
        doubled.extend_from_slice(&bytes);
        assert_eq!(
            open_kind(&app, kind, &doubled),
            Err(OpenV2Error::Authentication)
        );
    }
}

#[test]
fn random_bytes_never_open_and_never_panic() {
    let app = sealed(Algorithm::Aes256Gcm);
    let mut rng = Rng::new(0x5EA1_0001);
    for _ in 0..20_000 {
        let mut garbage = vec![0u8; rng.below(200) as usize];
        rng.fill(&mut garbage);
        for kind in KINDS {
            assert!(app.open(kind, &garbage).is_err());
            assert!(open_kind(&app, kind, &garbage).is_err());
            assert!(!decodes(&app, kind, &garbage));
        }
    }
}

#[test]
fn random_bytes_behind_a_valid_header_never_open() {
    // Garbage that gets as far as the cipher, for both v1 and v2 headers.
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let mut rng = Rng::new(0x5EA1_0002);
        for _ in 0..20_000 {
            let mut garbage = vec![0u8; rng.range(OVERHEAD as u64, 300) as usize];
            rng.fill(&mut garbage);
            garbage[0] = envelope::VERSION;
            garbage[1..5].copy_from_slice(&1u32.to_be_bytes());
            let kind = KINDS[rng.below(3) as usize];
            assert_eq!(app.open(kind, &garbage), Err(OpenError::Authentication));
            garbage[0] = envelope::VERSION_V2;
            assert_eq!(
                open_kind(&app, kind, &garbage),
                Err(OpenV2Error::Authentication)
            );
        }
    }
}

#[test]
fn random_damage_to_a_sealed_item_never_opens() {
    let app = sealed(Algorithm::ChaCha20Poly1305);
    let mut rng = Rng::new(0x5EA1_0003);
    for (kind, bytes) in one_of_each(&app) {
        for _ in 0..10_000 {
            let mut damaged = bytes.clone();
            for _ in 0..rng.range(1, 4) {
                if damaged.is_empty() {
                    break;
                }
                let at = rng.below(damaged.len() as u64) as usize;
                match rng.below(3) {
                    0 => damaged[at] = rng.next_u64() as u8,
                    1 => {
                        damaged.remove(at);
                    }
                    _ => damaged.insert(at, rng.next_u64() as u8),
                }
            }
            if damaged == bytes {
                continue;
            }
            assert!(!decodes(&app, kind, &damaged));
        }
    }
}

#[test]
fn random_facts_round_trip() {
    let mut rng = Rng::new(0x5EA1_0004);
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        for _ in 0..2_000 {
            let mut note = vec![0u8; rng.below(300) as usize];
            rng.fill(&mut note);
            let fact = deposit(rng.next_u64(), &note);
            let mut out = vec![0xEE; rng.below(8) as usize];
            let start = out.len();
            app.encode_fact(&fact, &fctx(), &mut out);
            assert!(out[..start].iter().all(|byte| *byte == 0xEE));
            assert_eq!(
                app.decode_fact(&out[start..], &fctx()).unwrap(),
                DecodeOutcome::Value(fact)
            );
        }
    }
}

#[test]
fn bytes_the_wrapped_application_cannot_decode_are_its_error() {
    // Correctly sealed, but not a fact the ledger knows.
    let app = sealed(Algorithm::Aes256Gcm);
    let mut bytes = Vec::new();
    app.seal(Kind::Fact, &[0xFF, 0xFF], &mut bytes).unwrap();
    assert_eq!(app.decode_fact(&bytes, &fctx()).unwrap_err().0, "bad fact");
    let mut bytes = Vec::new();
    app.seal(Kind::Reply, b"short", &mut bytes).unwrap();
    assert_eq!(
        app.decode_reply(&bytes, &fctx()).unwrap_err().0,
        "bad reply"
    );
    let mut bytes = Vec::new();
    app.seal(Kind::Snapshot, b"sho", &mut bytes).unwrap();
    assert_eq!(app.restore(&bytes, sctx()).unwrap_err().0, "bad snapshot");
}

#[test]
fn a_reply_can_be_opened_to_what_the_application_wrote() {
    let app = sealed(Algorithm::Aes256Gcm);
    let reply = Reply { balance: 77 };
    let mut plain = Vec::new();
    app.inner().encode_reply(&reply, &fctx(), &mut plain);
    let stored = reply_bytes(&app, &reply);
    assert_eq!(open_kind(&app, Kind::Reply, &stored).unwrap(), plain);
}

#[test]
fn two_applications_can_share_one_nonce_source() {
    let nonces = Arc::new(CounterNonces::seeded_by_os().unwrap());
    let first = Sealed::with_nonces(
        Ledger::new(),
        ring(Algorithm::Aes256Gcm),
        Arc::clone(&nonces),
    );
    let second = first.clone();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..200 {
        for app in [&first, &second] {
            let bytes = fact_bytes(app, &Fact::Marked(1));
            assert!(seen.insert(bytes[5..HEADER_LEN].to_vec()));
        }
    }
    assert_eq!(nonces.issued(), 400);
    // Either opens what the other sealed.
    let bytes = fact_bytes(&first, &deposit(3, b"shared"));
    assert_eq!(
        second.decode_fact(&bytes, &fctx()).unwrap(),
        DecodeOutcome::Value(deposit(3, b"shared"))
    );
}

#[test]
fn users_of_one_application_never_share_a_nonce() {
    let app = sealed(Algorithm::Aes256Gcm);
    // Four users of the one application, each sealing in its turn.
    let users: Vec<(u8, &Sealed<Ledger>)> = (0..4u8).map(|user| (user, &app)).collect();
    let per_user = 2_000;
    let mut nonces = Vec::new();
    for _ in 0..per_user {
        for (user, app) in &users {
            let fact = Fact::Marked(*user);
            let bytes = fact_bytes(app, &fact);
            assert_eq!(
                app.decode_fact(&bytes, &fctx()).unwrap(),
                DecodeOutcome::Value(fact)
            );
            nonces.push(bytes[5..HEADER_LEN].to_vec());
        }
    }
    let total = nonces.len();
    assert_eq!(total, 4 * per_user);
    nonces.sort_unstable();
    nonces.dedup();
    assert_eq!(nonces.len(), total);
    assert_eq!(app.nonces().issued(), total as u64);
}

/// A source with nothing left to give.
struct Spent;

impl NonceSource for Spent {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        None
    }
}

fn spent() -> Sealed<Ledger, Spent> {
    Sealed::with_nonces(Ledger::new(), ring(Algorithm::Aes256Gcm), Spent)
}

#[test]
fn without_a_nonce_nothing_is_written() {
    let app = spent();
    let mut out = b"prefix".to_vec();
    assert_eq!(
        app.seal(Kind::Fact, b"plain", &mut out),
        Err(SealError::NoNonce)
    );
    assert_eq!(out, b"prefix");
    // A snapshot is reported as not taken, and the buffer is untouched.
    assert!(!app.snapshot(&state(), sctx(), &mut out));
    assert_eq!(out, b"prefix");
    // Opening needs no nonce.
    let stored = fact_bytes(&sealed(Algorithm::Aes256Gcm), &Fact::Marked(1));
    assert_eq!(
        app.decode_fact(&stored, &fctx()).unwrap(),
        DecodeOutcome::Value(Fact::Marked(1))
    );
}

#[test]
#[should_panic(expected = "a fact could not be sealed: the nonce source has no nonces left")]
fn a_fact_that_cannot_be_sealed_stops_the_caller() {
    let mut out = Vec::new();
    spent().encode_fact(&Fact::Marked(1), &fctx(), &mut out);
}

#[test]
#[should_panic(expected = "a reply could not be sealed: the nonce source has no nonces left")]
fn a_reply_that_cannot_be_sealed_stops_the_caller() {
    let mut out = Vec::new();
    spent().encode_reply(&Reply { balance: 1 }, &fctx(), &mut out);
}

/// An application written as if each buffer it is handed were empty: it
/// clears or replaces the buffer before it writes. It has a snapshot only of
/// a state that holds something.
#[derive(Clone, Debug)]
struct Overwrites;

impl App for Overwrites {
    type Command = ();
    type Query = ();
    type Fact = Vec<u8>;
    type Reply = Vec<u8>;
    type Answer = ();
    type Rejection = ();
    type State = Vec<u8>;

    fn init(&self, _partition: u32) -> Vec<u8> {
        Vec::new()
    }

    fn decide(
        &self,
        _state: &Vec<u8>,
        _command: &(),
        _ctx: &zr_core::DecideCtx<'_>,
        _facts: &mut Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, ()> {
        Ok(Vec::new())
    }

    fn apply(&self, _state: &mut Vec<u8>, _fact: &Vec<u8>, _ctx: &mut zr_core::ApplyCtx<'_>) {}

    fn query(&self, _state: &Vec<u8>, _query: &(), _ctx: &zr_core::QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, zr_core::CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn encode_reply(&self, reply: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        *out = reply.clone();
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, zr_core::CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn snapshot(&self, state: &Vec<u8>, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.clear();
        out.extend_from_slice(state);
        !state.is_empty()
    }
}

fn overwrites() -> Sealed<Overwrites> {
    Sealed::new(Overwrites, ring(Algorithm::Aes256Gcm), SEED)
}

/// What a buffer that held `prefix` holds after an [`Overwrites`] item was
/// sealed into it: `prefix` as it was, then one sealed item that opens as
/// `kind` to `plain`, and the plaintext nowhere in the clear.
fn sealed_after(app: &Sealed<Overwrites>, kind: Kind, prefix: &[u8], out: &[u8], plain: &[u8]) {
    assert_eq!(&out[..prefix.len()], prefix, "what was there is left");
    let item = &out[prefix.len()..];
    assert_eq!(item.len(), plain.len() + OVERHEAD);
    assert_eq!(open_kind(app, kind, item).unwrap(), plain);
    assert!(
        !out.windows(8).any(|w| w == &plain[..8]),
        "no plaintext in the clear"
    );
}

/// The prefixes a buffer is handed with: none, as the engine hands every
/// buffer, and some bytes already there.
const PREFIXES: [&[u8]; 2] = [b"", b"prefix"];

#[test]
fn a_fact_encoder_that_clears_its_buffer_is_sealed_as_it_wrote() {
    let app = overwrites();
    for prefix in PREFIXES {
        let mut out = prefix.to_vec();
        app.encode_fact(&vec![7u8; 64], &fctx(), &mut out);
        sealed_after(&app, Kind::Fact, prefix, &out, &[7u8; 64]);
        assert_eq!(
            app.decode_fact(&out[prefix.len()..], &fctx()).unwrap(),
            DecodeOutcome::Value(vec![7u8; 64])
        );
    }
}

#[test]
fn a_reply_encoder_that_replaces_its_buffer_is_sealed_as_it_wrote() {
    let app = overwrites();
    for prefix in PREFIXES {
        let mut out = prefix.to_vec();
        app.encode_reply(&vec![7u8; 64], &fctx(), &mut out);
        sealed_after(&app, Kind::Reply, prefix, &out, &[7u8; 64]);
        assert_eq!(
            app.decode_reply(&out[prefix.len()..], &fctx()).unwrap(),
            DecodeOutcome::Value(vec![7u8; 64])
        );
    }
}

#[test]
fn a_snapshot_that_clears_its_buffer_is_sealed_as_it_wrote() {
    let app = overwrites();
    for prefix in PREFIXES {
        let mut out = prefix.to_vec();
        assert!(app.snapshot(&vec![7u8; 64], sctx(), &mut out));
        sealed_after(&app, Kind::Snapshot, prefix, &out, &[7u8; 64]);
    }
}

#[test]
fn a_snapshot_that_clears_its_buffer_and_has_none_leaves_the_buffer_as_it_was() {
    let app = overwrites();
    for prefix in PREFIXES {
        let mut out = prefix.to_vec();
        assert!(!app.snapshot(&Vec::new(), sctx(), &mut out));
        assert_eq!(out, prefix);
    }
}

/// The engine encodes each fact into one buffer it empties and uses again.
/// Sealed there, a fact takes no more room the second time than the first.
#[test]
fn sealing_into_a_buffer_used_again_takes_no_more_room_after_the_first_time() {
    let app = sealed(Algorithm::Aes256Gcm);
    let fact = deposit(5, b"for the roof fund");
    let mut out = Vec::new();
    app.encode_fact(&fact, &fctx(), &mut out);
    let first = out.clone();
    let room = out.capacity();
    for _ in 0..100 {
        out.clear();
        app.encode_fact(&fact, &fctx(), &mut out);
        assert_eq!(out.capacity(), room);
        assert_eq!(out.len(), first.len());
        assert_eq!(
            app.decode_fact(&out, &fctx()).unwrap(),
            DecodeOutcome::Value(fact.clone())
        );
    }
}

#[test]
fn debug_output_shows_no_key() {
    let app = sealed(Algorithm::Aes256Gcm);
    let shown = format!("{app:?}");
    assert!(shown.contains("Ledger"));
    assert!(shown.contains("Aes256Gcm"));
    assert!(!shown.to_lowercase().contains("a1a1"));
    assert!(!shown.contains("161, 161"));
}

#[test]
fn the_wrapped_application_can_be_taken_back() {
    let app = Sealed::new(
        Ledger { snapshots: false },
        ring(Algorithm::Aes256Gcm),
        SEED,
    );
    assert!(!app.inner().snapshots);
    assert_eq!(app.keys().current(), 1);
    let inner: Ledger = app.into_inner();
    assert!(!inner.snapshots);
}

#[test]
fn sealed_snapshot_refuses_wrong_partition_and_wrong_position_while_v1_still_opens() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let st = state();
        let bytes = snapshot_bytes(&app, &st);

        // Exact context restores cleanly.
        assert_eq!(app.restore(&bytes, sctx()).unwrap(), st);

        // Copying to another partition fails AEAD authentication.
        let other_part = SnapshotCtx::new(
            4,
            Position {
                partition: 4,
                lsn: Lsn(9),
            },
        );
        assert_eq!(
            app.open_snapshot_with_context(other_part, &bytes),
            Err(OpenV2Error::Authentication)
        );
        assert!(app.restore(&bytes, other_part).is_err());

        // Copying to another position on the same partition fails AEAD authentication.
        for wrong_lsn in [Lsn(0), Lsn(8), Lsn(10), Lsn(999)] {
            let other_pos = SnapshotCtx::new(
                3,
                Position {
                    partition: 3,
                    lsn: wrong_lsn,
                },
            );
            assert_eq!(
                app.open_snapshot_with_context(other_pos, &bytes),
                Err(OpenV2Error::Authentication),
                "{algorithm:?} lsn={wrong_lsn:?}"
            );
            assert!(app.restore(&bytes, other_pos).is_err());
        }

        // Inconsistent SnapshotCtx (partition != position.partition) is refused before cipher.
        let mismatched = SnapshotCtx::new(
            3,
            Position {
                partition: 4,
                lsn: Lsn(9),
            },
        );
        assert!(matches!(
            app.open_snapshot_with_context(mismatched, &bytes),
            Err(OpenV2Error::Context(_))
        ));
        assert!(app.restore(&bytes, mismatched).is_err());

        // Legacy version-1 snapshot remains readable at any position on its partition.
        let mut plain = Vec::new();
        assert!(app.inner().snapshot(&st, sctx(), &mut plain));
        let mut v1 = Vec::new();
        app.seal(Kind::Snapshot, &plain, &mut v1).unwrap();
        assert_eq!(app.restore(&v1, sctx()).unwrap(), st);
        assert_eq!(
            app.restore(
                &v1,
                SnapshotCtx::new(
                    3,
                    Position {
                        partition: 3,
                        lsn: Lsn(42),
                    },
                ),
            )
            .unwrap(),
            st
        );
    }
}

#[test]
fn sealed_fact_and_reply_refuse_wrong_partition_key_and_position_while_v1_still_opens() {
    for algorithm in ALGORITHMS {
        let app = sealed(algorithm);
        let fact = deposit(42, b"bound payload");
        let reply = Reply { balance: 42 };
        let fact_v2 = fact_bytes(&app, &fact);
        let reply_v2 = reply_bytes(&app, &reply);

        // Exact context succeeds.
        assert_eq!(
            app.decode_fact(&fact_v2, &fctx()).unwrap(),
            DecodeOutcome::Value(fact.clone())
        );
        assert_eq!(
            app.decode_reply(&reply_v2, &fctx()).unwrap(),
            DecodeOutcome::Value(reply.clone())
        );

        let wrong_contexts = [
            // Another partition.
            CodecCtx::new(
                4,
                b"account-1",
                Position {
                    partition: 4,
                    lsn: Lsn(9),
                },
            ),
            // Another routing key.
            CodecCtx::new(
                3,
                b"account-2",
                Position {
                    partition: 3,
                    lsn: Lsn(9),
                },
            ),
            // Empty routing key.
            CodecCtx::new(
                3,
                b"",
                Position {
                    partition: 3,
                    lsn: Lsn(9),
                },
            ),
            // Earlier LSN.
            CodecCtx::new(
                3,
                b"account-1",
                Position {
                    partition: 3,
                    lsn: Lsn(8),
                },
            ),
            // Later LSN.
            CodecCtx::new(
                3,
                b"account-1",
                Position {
                    partition: 3,
                    lsn: Lsn(10),
                },
            ),
        ];
        for wrong in wrong_contexts {
            assert_eq!(
                app.open_fact_with_context(wrong, &fact_v2),
                Err(OpenV2Error::Authentication)
            );
            assert_eq!(
                app.open_reply_with_context(wrong, &reply_v2),
                Err(OpenV2Error::Authentication)
            );
            assert!(app.decode_fact(&fact_v2, &wrong).is_err());
            assert!(app.decode_reply(&reply_v2, &wrong).is_err());
        }

        // Inconsistent CodecCtx (partition != position.partition) is refused before cipher.
        let mismatched = CodecCtx::new(
            3,
            b"account-1",
            Position {
                partition: 4,
                lsn: Lsn(9),
            },
        );
        assert!(matches!(
            app.open_fact_with_context(mismatched, &fact_v2),
            Err(OpenV2Error::Context(_))
        ));
        assert!(app.decode_fact(&fact_v2, &mismatched).is_err());
        assert!(app.decode_reply(&reply_v2, &mismatched).is_err());

        // Legacy version-1 fact and reply remain readable at any valid context.
        let mut plain_fact = Vec::new();
        app.inner().encode_fact(&fact, &fctx(), &mut plain_fact);
        let mut v1_fact = Vec::new();
        app.seal(Kind::Fact, &plain_fact, &mut v1_fact).unwrap();

        let mut plain_reply = Vec::new();
        app.inner().encode_reply(&reply, &fctx(), &mut plain_reply);
        let mut v1_reply = Vec::new();
        app.seal(Kind::Reply, &plain_reply, &mut v1_reply).unwrap();

        for any_valid in [
            fctx(),
            wrong_contexts[0],
            wrong_contexts[1],
            wrong_contexts[4],
        ] {
            assert_eq!(
                app.decode_fact(&v1_fact, &any_valid).unwrap(),
                DecodeOutcome::Value(fact.clone())
            );
            assert_eq!(
                app.decode_reply(&v1_reply, &any_valid).unwrap(),
                DecodeOutcome::Value(reply.clone())
            );
        }
    }
}

#[test]
fn erased_key_propagates_through_sealed_app_and_rejects_invalid_positions() {
    let mut keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let writer = Sealed::new(Ledger::new(), keys.clone(), SEED);
    let at_5 = CodecCtx::new(
        3,
        b"acct/1",
        Position {
            partition: 3,
            lsn: Lsn(5),
        },
    );
    let snap_5 = SnapshotCtx::new(
        3,
        Position {
            partition: 3,
            lsn: Lsn(5),
        },
    );
    let mut fact_bytes = Vec::new();
    writer.encode_fact(&deposit(7, b"secret"), &at_5, &mut fact_bytes);
    let mut reply_bytes = Vec::new();
    writer.encode_reply(&Reply { balance: 7 }, &at_5, &mut reply_bytes);
    let mut snap_bytes = Vec::new();
    assert!(writer.snapshot(&state(), snap_5, &mut snap_bytes));

    // Rotate to key 2 and tombstone key 1 at q = (3, 10).
    let q = Position {
        partition: 3,
        lsn: Lsn(10),
    };
    keys.rotate(2, Algorithm::ChaCha20Poly1305, &KEY_B).unwrap();
    keys.tombstone(1, q).unwrap();
    let reader = Sealed::new(Ledger::new(), keys, [9; NONCE_LEN]);

    // p < q on same partition -> DecodeOutcome::Erased { by: q }.
    assert_eq!(
        reader.decode_fact(&fact_bytes, &at_5),
        Ok(DecodeOutcome::Erased { by: q })
    );
    assert_eq!(
        reader.decode_reply(&reply_bytes, &at_5),
        Ok(DecodeOutcome::Erased { by: q })
    );

    // p == q, p > q, and another partition -> Err(CodecError) (InvalidErasure).
    for invalid in [
        CodecCtx::new(3, b"acct/1", q),
        CodecCtx::new(
            3,
            b"acct/1",
            Position {
                partition: 3,
                lsn: Lsn(11),
            },
        ),
        CodecCtx::new(
            4,
            b"acct/1",
            Position {
                partition: 4,
                lsn: Lsn(5),
            },
        ),
    ] {
        assert!(reader.decode_fact(&fact_bytes, &invalid).is_err());
        assert!(reader.decode_reply(&reply_bytes, &invalid).is_err());
    }

    // Snapshots are never erased in place: restore fails even for p < q.
    assert!(reader.restore(&snap_bytes, snap_5).is_err());
}
