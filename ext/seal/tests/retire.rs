//! Retiring a seal key: refused, with the count, while a stored item is
//! sealed with it, and refused with any count that may have missed one.

use zero_rs_seal::keys::RetireError;
use zero_rs_seal::nonce::CounterNonces;
use zero_rs_seal::{Algorithm, KeyRing, Kind, envelope};

const OLD: [u8; 32] = [0x0A; 32];
const NEW: [u8; 32] = [0x0B; 32];
const THIRD: [u8; 32] = [0x0C; 32];

/// `n` facts sealed with the current key of `keys`.
fn sealed_with(keys: &KeyRing, n: usize) -> Vec<Vec<u8>> {
    let nonces = CounterNonces::seeded_by_os().unwrap();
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
    let old = sealed_with(&ring, 3);
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &NEW).unwrap();
    let new = sealed_with(&ring, 5);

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
    references.complete();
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
    references.complete();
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
    let mut while_current = ring.references();
    while_current.complete();
    ring.rotate(2, Algorithm::Aes256Gcm, &NEW).unwrap();
    let mut now = ring.references();
    now.complete();
    assert_eq!(ring.retire(2, &now), Err(RetireError::Current(2)));
    assert_eq!(ring.retire(1, &while_current), Err(RetireError::Stale(1)));
    // Counted before key 3 was in the ring.
    ring.add(3, Algorithm::Aes256Gcm, &THIRD).unwrap();
    assert_eq!(ring.retire(3, &now), Err(RetireError::Stale(3)));
    assert_eq!(ring.retire(9, &now), Err(RetireError::Unknown(9)));
    assert_eq!(ring.len(), 3);

    // With a count of the ring as it is now, a key before the current one
    // goes, and the current key stays current.
    let mut now = ring.references();
    now.complete();
    assert_eq!(ring.retire(1, &now), Ok(()));
    assert_eq!(ring.current(), 2);
    let after = sealed_with(&ring, 1);
    assert_eq!(envelope::key_id(&after[0]), Some(2));
}

#[test]
fn a_count_never_marked_complete_retires_nothing() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    ring.rotate(2, Algorithm::Aes256Gcm, &NEW).unwrap();
    // Nothing was walked: the count is empty, as one that found nothing is.
    let mut references = ring.references();
    assert_eq!(references.of(1), 0);
    assert_eq!(ring.retire(1, &references), Err(RetireError::Incomplete(1)));
    assert!(ring.contains(1));
    // Only the caller can say the count is whole.
    references.complete();
    assert_eq!(ring.retire(1, &references), Ok(()));
    assert!(!ring.contains(1));
}

#[test]
fn a_count_taken_before_the_current_key_changed_retires_nothing() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    ring.rotate(2, Algorithm::Aes256Gcm, &NEW).unwrap();
    // Counted while key 2 seals, when nothing is sealed with key 1.
    let mut references = ring.references();
    references.complete();
    // Key 1 seals again for a while, and then key 2 once more.
    ring.set_current(1).unwrap();
    let sealed = sealed_with(&ring, 1);
    ring.set_current(2).unwrap();
    assert_eq!(ring.retire(1, &references), Err(RetireError::Stale(1)));
    assert!(ring.contains(1));
    // A count taken now finds what key 1 sealed.
    let mut references = ring.references();
    references.count(&sealed[0]);
    references.complete();
    assert_eq!(
        ring.retire(1, &references),
        Err(RetireError::Referenced { id: 1, count: 1 })
    );
    assert!(ring.contains(1));
}

#[test]
fn an_item_that_could_not_be_read_keeps_every_key() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    ring.rotate(2, Algorithm::Aes256Gcm, &NEW).unwrap();
    // An item whose header cannot be read may have been sealed with key 1.
    let mut references = ring.references();
    for item in sealed_with(&ring, 2) {
        references.count(&item);
    }
    references.count(b"short");
    references.complete();
    assert_eq!(
        ring.retire(1, &references),
        Err(RetireError::Unread { id: 1, count: 1 })
    );
    // So may one that could not be read at all.
    let mut references = ring.references();
    references.count_unreadable();
    references.complete();
    assert_eq!(
        ring.retire(1, &references),
        Err(RetireError::Unread { id: 1, count: 1 })
    );
    assert!(ring.contains(1));
}

#[test]
fn items_that_name_no_key_of_the_ring_are_counted_apart() {
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    let other = KeyRing::new(7, Algorithm::Aes256Gcm, &NEW).unwrap();
    let mut references = ring.references();
    references.count(&sealed_with(&other, 1)[0]);
    references.count(b"short");
    references.count(&[]);
    references.count(&sealed_with(&ring, 1)[0]);
    assert_eq!(references.other(), 3);
    assert_eq!(references.of(1), 1);
    assert_eq!(references.of(7), 0);
}

#[test]
fn a_dropped_copy_of_a_ring_leaves_the_ring_it_was_copied_from_working() {
    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &NEW).unwrap();
    let sealed = sealed_with(&ring, 2);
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
    let more = sealed_with(&ring, 1);
    assert_eq!(
        envelope::open(&ring, Kind::Fact, &more[0]).unwrap(),
        b"fact 0"
    );
}

#[test]
fn counts_log_records_snapshots_and_remembered_replies_separately() {
    use zr_core::record::{RecordView, RecordWriter, put_group_record, put_system_record};
    use zr_core::{IdemKey, Timestamp};

    let nonces = CounterNonces::seeded_by_os().unwrap();
    let seal_one = |keys: &KeyRing, kind: Kind, plain: &[u8]| {
        let mut out = Vec::new();
        envelope::seal(keys, &nonces, kind, plain, &mut out).unwrap();
        out
    };

    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &OLD).unwrap();
    let old_fact = seal_one(&ring, Kind::Fact, b"fact-v1");
    let old_reply = seal_one(&ring, Kind::Reply, b"reply-v1");
    let old_snap = seal_one(&ring, Kind::Snapshot, b"snap-v1");

    ring.rotate(2, Algorithm::ChaCha20Poly1305, &NEW).unwrap();
    let new_fact = seal_one(&ring, Kind::Fact, b"fact-v2");
    let new_reply = seal_one(&ring, Kind::Reply, b"reply-v2");
    let new_snap = seal_one(&ring, Kind::Snapshot, b"snap-v2");

    // Idempotent log record carrying one sealed reply (key 1) and two sealed facts (key 1 and 2).
    let mut idem_buf = Vec::new();
    let mut writer = RecordWriter::begin(
        &mut idem_buf,
        Timestamp(10),
        Some(IdemKey(99)),
        None,
        b"acct:1",
        &old_reply,
    );
    writer.fact(|out| out.extend_from_slice(&old_fact));
    writer.fact(|out| out.extend_from_slice(&new_fact));
    writer.finish();
    let idem_record = RecordView::parse(&idem_buf).unwrap();

    // Non-idempotent log record has an empty reply (skipped) and one sealed fact (key 2).
    let mut plain_buf = Vec::new();
    let mut writer = RecordWriter::begin(&mut plain_buf, Timestamp(11), None, None, b"acct:2", &[]);
    writer.fact(|out| out.extend_from_slice(&new_fact));
    writer.finish();
    let plain_record = RecordView::parse(&plain_buf).unwrap();

    // Group and system records carry no sealed items and must be skipped.
    let mut group_buf = Vec::new();
    put_group_record(&mut group_buf, Timestamp(12), b"member-change").unwrap();
    let group_record = RecordView::parse(&group_buf).unwrap();

    let mut sys_buf = Vec::new();
    put_system_record(
        &mut sys_buf,
        Timestamp(13),
        1,
        &[(&[7u8; 16][..], Timestamp(50))],
    )
    .unwrap();
    let sys_record = RecordView::parse(&sys_buf).unwrap();

    // Combined scan: key 1 referenced by 1 fact + 1 record reply + 1 snapshot + 1 remembered reply = 4.
    let mut refs = ring.references();
    refs.count_record(&idem_record);
    refs.count_record(&plain_record);
    refs.count_record(&group_record);
    refs.count_record(&sys_record);
    refs.count(&old_snap);
    refs.count(&old_reply); // remembered reply stored in a snapshot's idempotency table
    refs.count(&new_snap);
    refs.complete();

    assert_eq!(refs.other(), 0);
    assert_eq!(refs.of(1), 4);
    assert_eq!(refs.of(2), 3);
    assert_eq!(refs.referenced_ids().collect::<Vec<_>>(), vec![1, 2]);
    let mut candidate = ring.clone();
    assert_eq!(
        candidate.retire(1, &refs),
        Err(RetireError::Referenced { id: 1, count: 4 })
    );

    // Referenced only by a snapshot: still refused with count 1.
    let mut snap_only = ring.references();
    snap_only.count(&old_snap);
    snap_only.count(&new_fact);
    snap_only.complete();
    assert_eq!(snap_only.referenced_ids().collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(
        candidate.retire(1, &snap_only),
        Err(RetireError::Referenced { id: 1, count: 1 })
    );

    // Referenced only by a remembered reply: still refused with count 1.
    let mut reply_only = ring.references();
    reply_only.count(&old_reply);
    reply_only.count(&new_snap);
    reply_only.complete();
    assert_eq!(reply_only.referenced_ids().collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(
        candidate.retire(1, &reply_only),
        Err(RetireError::Referenced { id: 1, count: 1 })
    );

    // Once all records, snapshots, and remembered replies use key 2, key 1 retires.
    let mut clean = ring.references();
    clean.count_record(&plain_record);
    clean.count(&new_reply);
    clean.count(&new_snap);
    clean.complete();
    assert_eq!(clean.of(1), 0);
    assert_eq!(clean.referenced_ids().collect::<Vec<_>>(), vec![2]);
    assert_eq!(candidate.retire(1, &clean), Ok(()));
    assert!(!candidate.contains(1));

    // Corrupt idempotent record with an empty reply is counted as unreadable, blocking retirement.
    let mut corrupt_buf = Vec::new();
    let mut writer = RecordWriter::begin(
        &mut corrupt_buf,
        Timestamp(14),
        Some(IdemKey(100)),
        None,
        b"acct:3",
        &[],
    );
    writer.fact(|out| out.extend_from_slice(&new_fact));
    writer.finish();
    let corrupt_record = RecordView::parse(&corrupt_buf).unwrap();
    let mut bad_refs = ring.references();
    bad_refs.count_record(&corrupt_record);
    bad_refs.complete();
    assert_eq!(bad_refs.other(), 1);
    let mut blocked = ring.clone();
    assert_eq!(
        blocked.retire(1, &bad_refs),
        Err(RetireError::Unread { id: 1, count: 1 })
    );
}
