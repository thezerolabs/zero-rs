//! Retiring a seal key: refused, with the count, while a stored item is
//! sealed with it.

use zero_rs_seal::keys::RetireError;
use zero_rs_seal::nonce::CounterNonces;
use zero_rs_seal::{Algorithm, KeyRing, Kind, envelope};

const OLD: [u8; 32] = [0x0A; 32];
const NEW: [u8; 32] = [0x0B; 32];
const THIRD: [u8; 32] = [0x0C; 32];

/// `n` facts sealed with the current key of `keys`.
fn sealed_with(keys: &KeyRing, seed: u8, n: usize) -> Vec<Vec<u8>> {
    let nonces = CounterNonces::new([seed; 12]);
    (0..n)
        .map(|i| {
            let mut out = Vec::new();
            let fact = format!("fact {i}");
            envelope::seal(keys, &nonces, Kind::Fact, fact.as_bytes(), &mut out).unwrap();
            out
        })
        .collect()
}

#[test]
fn a_key_with_no_references_is_retired_and_one_still_referenced_is_refused_with_its_count() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    let old = sealed_with(&ring, 1, 3);
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &NEW).unwrap();
    let new = sealed_with(&ring, 2, 5);

    // The log still holds the three facts sealed with key 1.
    let mut references = ring.references();
    for item in old.iter().chain(&new) {
        references.count(item);
    }
    assert_eq!(references.of(1), 3);
    assert_eq!(references.of(2), 5);
    assert_eq!(
        references.counts().collect::<Vec<_>>(),
        vec![(1, 3), (2, 5)]
    );
    assert_eq!(references.other(), 0);
    let mut next = ring.clone();
    let refused = next.retire(1, &references);
    assert_eq!(refused, Err(RetireError::Referenced { id: 1, count: 3 }));
    assert_eq!(
        refused.unwrap_err().to_string(),
        "key 1 still seals 3 stored items"
    );
    assert!(next.contains(1));

    // Once the log has released them, nothing refers to key 1 and it goes.
    let mut references = ring.references();
    for item in &new {
        references.count(item);
    }
    assert_eq!(references.of(1), 0);
    assert_eq!(next.retire(1, &references), Ok(()));
    assert!(!next.contains(1));
    assert_eq!(next.current(), 2);
    assert_eq!(next.ids().collect::<Vec<_>>(), vec![2]);
    // What key 2 sealed still opens; what key 1 sealed no longer does.
    assert_eq!(
        envelope::open(&next, Kind::Fact, &new[4]).unwrap(),
        b"fact 4"
    );
    assert!(envelope::open(&next, Kind::Fact, &old[0]).is_err());
}

#[test]
fn the_current_key_and_a_count_that_may_have_missed_items_retire_nothing() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    // Counted while key 1 still sealed: what it sealed after is not in it.
    let while_current = ring.references();
    ring.rotate(2, Algorithm::Aes256Gcm, &NEW).unwrap();
    let now = ring.references();
    assert_eq!(ring.retire(2, &now), Err(RetireError::Current(2)));
    assert_eq!(
        ring.retire(1, &while_current),
        Err(RetireError::Uncounted(1))
    );
    // Counted before key 3 was in the ring.
    ring.add(3, Algorithm::Aes256Gcm, &THIRD).unwrap();
    assert_eq!(ring.retire(3, &now), Err(RetireError::Uncounted(3)));
    assert_eq!(ring.retire(9, &now), Err(RetireError::Unknown(9)));
    assert_eq!(ring.len(), 3);

    // A key before the current one goes, and the current key stays current.
    assert_eq!(ring.retire(1, &now), Ok(()));
    assert_eq!(ring.current(), 2);
    let after = sealed_with(&ring, 3, 1);
    assert_eq!(envelope::key_id(&after[0]), Some(2));
}

#[test]
fn items_that_name_no_key_of_the_ring_are_counted_apart() {
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    let other = KeyRing::new(7, Algorithm::Aes256Gcm, &NEW).unwrap();
    let mut references = ring.references();
    references.count(&sealed_with(&other, 4, 1)[0]);
    references.count(b"short");
    references.count(&[]);
    references.count(&sealed_with(&ring, 5, 1)[0]);
    assert_eq!(references.other(), 3);
    assert_eq!(references.of(1), 1);
    assert_eq!(references.of(7), 0);
}

#[test]
fn a_dropped_copy_of_a_ring_leaves_the_ring_it_was_copied_from_working() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &NEW).unwrap();
    let sealed = sealed_with(&ring, 6, 2);
    for _ in 0..3 {
        // Each copy wipes its own keys when it is dropped.
        let copy = ring.clone();
        assert_eq!(
            envelope::open(&copy, Kind::Fact, &sealed[1]).unwrap(),
            b"fact 1"
        );
        drop(copy);
    }
    assert_eq!(
        envelope::open(&ring, Kind::Fact, &sealed[0]).unwrap(),
        b"fact 0"
    );
    let more = sealed_with(&ring, 7, 1);
    assert_eq!(
        envelope::open(&ring, Kind::Fact, &more[0]).unwrap(),
        b"fact 0"
    );
}
