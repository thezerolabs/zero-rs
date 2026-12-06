//! What a token check takes from a server that keeps revokes and retired
//! keys in its log: holds read back with their end, keys retired for good,
//! the rules a hold's end is worked out from, and the freshness gate.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, MAX_REVOKED, SetKeysError, TokenAuth, issue};
use zr_core::{Nanos, RefusalCode, Timestamp};
use zr_gateway::{
    ChangeRefusal, Changed, Check, CheckCtx, ConnInfo, Ends, Freshness, Grant, Hold, Message,
    RetireKey, Revocation, Revoke, Verdict,
};

const SECOND: u64 = 1_000_000_000;
const HOUR: u64 = 3_600 * SECOND;
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);

/// A token for alice under the current key of `keys`, with an id of
/// sixteen bytes `id`, that expires in an hour.
fn token(keys: &Keys, id: u8) -> String {
    issue(
        keys,
        &Claims::new("alice", Timestamp(NOW.0 + HOUR))
            .unwrap()
            .with_id(TokenId::new([id; 16]))
            .with_issued_at(NOW),
    )
}

fn send_at(auth: &mut TokenAuth, credential: &str, now: Nanos, wall: Timestamp) -> Verdict {
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now,
        wall,
    };
    let mut message = Message::query(1, "q", "k", "").with_credential(credential.to_string());
    auth.check(&mut message, &ctx)
}

fn send(auth: &mut TokenAuth, credential: &str) -> Verdict {
    send_at(auth, credential, 0, NOW)
}

fn refused(verdict: Verdict) -> (RefusalCode, String) {
    match verdict {
        Verdict::Refuse(refusal) => (refusal.code, refusal.detail),
        Verdict::Pass => panic!("the credential passed"),
    }
}

/// A hold refuses its id while the wall clock is before its end, and only
/// then; it is never turned down, an end that has passed holds nothing, and
/// holding an id again keeps the later end.
#[test]
fn a_hold_refuses_its_id_until_its_end_and_is_never_turned_down() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(Duration::from_secs(2))
        .unwrap();
    let end = Timestamp(NOW.0 + 10 * SECOND);
    assert_eq!(
        auth.change(&Hold::new([7; 16], end), NOW),
        Changed::Applied(Ends::Nothing)
    );
    let t = token(&keys, 7);
    assert_eq!(
        refused(send(&mut auth, &t)),
        (RefusalCode::Unauthorized, "revoked credential".into())
    );
    assert_eq!(send(&mut auth, &token(&keys, 8)), Verdict::Pass);
    // An earlier end does not shorten it.
    auth.hold(TokenId::new([7; 16]), Timestamp(NOW.0 + SECOND), NOW);
    // The table forgets it at its end, which it learns of at the next
    // revoke: one nanosecond before, it is still held.
    auth.hold(
        TokenId::new([9; 16]),
        Timestamp(u64::MAX),
        Timestamp(end.0 - 1),
    );
    assert_eq!(auth.revoked(), 2);
    assert!(matches!(
        send_at(&mut auth, &t, 0, Timestamp(end.0 - 1)),
        Verdict::Refuse(_)
    ));
    auth.hold(TokenId::new([9; 16]), Timestamp(u64::MAX), end);
    assert_eq!(auth.revoked(), 1, "held until its end and no longer");
    assert_eq!(send_at(&mut auth, &t, 0, end), Verdict::Pass);
    // An end that has passed holds nothing.
    assert_eq!(
        auth.change(&Hold::new([5; 16], NOW), NOW),
        Changed::Applied(Ends::Nothing)
    );
    assert_eq!(send(&mut auth, &token(&keys, 5)), Verdict::Pass);
}

/// With the table full, a revoke made on this node is turned down, but a
/// hold read back from the log is taken: the id that ends first goes.
#[test]
fn a_full_table_drops_the_id_that_ends_first_to_take_a_hold() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone());
    let id = |n: usize| {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(n as u64 + 1_000).to_le_bytes());
        id
    };
    for n in 0..MAX_REVOKED {
        let end = Timestamp(NOW.0 + HOUR + n as u64);
        auth.hold(TokenId::new(id(n)), end, NOW);
    }
    assert_eq!(auth.revoked(), MAX_REVOKED);
    assert_eq!(
        auth.change(&Revoke::new([7; 16], Timestamp(NOW.0 + HOUR)), NOW),
        Changed::Refused(ChangeRefusal::Full)
    );
    // A hold that ends before every one held is the one not held.
    auth.hold(TokenId::new([6; 16]), Timestamp(NOW.0 + 1), NOW);
    assert_eq!(send(&mut auth, &token(&keys, 6)), Verdict::Pass);
    // One that ends later takes the place of the first to end.
    assert_eq!(
        auth.change(&Hold::new([7; 16], Timestamp(NOW.0 + 2 * HOUR)), NOW),
        Changed::Applied(Ends::Nothing)
    );
    assert_eq!(auth.revoked(), MAX_REVOKED);
    assert!(matches!(
        send(&mut auth, &token(&keys, 7)),
        Verdict::Refuse(_)
    ));
    let first = issue(
        &keys,
        &Claims::new("alice", Timestamp(NOW.0 + HOUR))
            .unwrap()
            .with_id(TokenId::new(id(0)))
            .with_issued_at(NOW),
    );
    assert_eq!(
        send(&mut auth, &first),
        Verdict::Pass,
        "the first to end went"
    );
}

/// A retired key's tokens are refused, the current key's too; its grants
/// are no longer held; keys that hold it again are turned down; and only
/// its id is ever given.
#[test]
fn a_retired_key_refuses_its_tokens_for_good() {
    let mut keys = Keys::new(1, &[0x11; 32]).unwrap();
    keys.add(2, &[0x22; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone());
    let mut under_two = keys.clone();
    under_two.set_current(2).unwrap();
    let one = token(&keys, 7);
    let two = token(&under_two, 8);
    assert_eq!(send(&mut auth, &one), Verdict::Pass);
    let grant = Grant::new(Timestamp(NOW.0 + HOUR), Some([7; 16])).with_key(1);
    assert!(auth.holds(&grant));

    // The current key: refused, though it stays the one that signs.
    assert_eq!(
        auth.change(&RetireKey::new(1), NOW),
        Changed::Applied(Ends::Keys(vec![1]))
    );
    assert_eq!(
        refused(send(&mut auth, &one)),
        (RefusalCode::Unauthorized, "invalid credential".into())
    );
    assert!(!auth.holds(&grant));
    assert_eq!(send(&mut auth, &two), Verdict::Pass);
    // Another key: dropped as well.
    assert!(auth.retire_key(2));
    assert!(!auth.retire_key(2), "retired already");
    assert!(!auth.keys().contains(2));
    assert!(matches!(send(&mut auth, &two), Verdict::Refuse(_)));
    // Keys that hold a retired id again are turned down.
    let again = Keys::new(2, &[0x33; 32]).unwrap();
    assert_eq!(
        auth.change(&again, NOW),
        Changed::Refused(ChangeRefusal::Retired { key: 2 })
    );
    assert_eq!(auth.set_keys(again), Err(SetKeysError::Retired(2)));
    assert!(
        SetKeysError::Retired(2).to_string().contains("retired"),
        "{}",
        SetKeysError::Retired(2)
    );
    // What a server writes to its log for it is the id: four bytes.
    assert_eq!(std::mem::size_of::<RetireKey>(), 4);
}

/// The rules a server works out a hold's end from are the check's cap on
/// lifetimes and its leeway, and the end it gives outlasts the check's own
/// revoke of the same token.
#[test]
fn the_check_says_how_long_a_revoke_must_be_held() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let auth = TokenAuth::new(keys.clone());
    assert_eq!(auth.revocation(), Some(Revocation::new(None, 0)));
    let mut auth = TokenAuth::new(keys.clone())
        .max_lifetime(Some(Duration::from_secs(3_600)))
        .leeway(Duration::from_secs(2))
        .unwrap();
    let rules = auth.revocation().expect("a token check gives its rules");
    assert_eq!(rules, Revocation::new(Some(HOUR), 2 * SECOND));
    // The check's own revoke and a hold with the end the rules give end
    // together, with no skew.
    let until = Timestamp(NOW.0 + 10 * SECOND);
    let end = rules.end(until, NOW, 0).unwrap();
    let mut own = auth.clone();
    own.revoke(TokenId::new([7; 16]), until, NOW).unwrap();
    auth.hold(TokenId::new([7; 16]), end, NOW);
    for (wall, held) in [(end.0 - 1, 1), (end.0, 0)] {
        let other = TokenId::new([1; 16]);
        own.revoke(other, Timestamp(u64::MAX - HOUR), Timestamp(wall))
            .unwrap();
        auth.hold(other, Timestamp(u64::MAX), Timestamp(wall));
        assert_eq!((own.revoked(), auth.revoked()), (held + 1, held + 1));
    }
}

/// A token is refused `Unavailable` with the hint while the bound has
/// passed, before it is read and without counting against its source; a
/// message with no credential is not gated; a bound that stops moving turns
/// into the refusal once it has passed, and passes again once it moves.
#[test]
fn a_stale_copy_of_the_revokes_refuses_tokens_unavailable() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone()).allow_anonymous(true);
    let until = Arc::new(AtomicU64::new(1_000));
    assert_eq!(
        auth.change(&Freshness::new(until.clone(), 0, 300), NOW),
        Changed::Applied(Ends::Nothing)
    );
    let t = token(&keys, 7);
    assert_eq!(send_at(&mut auth, &t, 999, NOW), Verdict::Pass);
    for _ in 0..1_000 {
        match send_at(&mut auth, &t, 1_000, NOW) {
            Verdict::Refuse(refusal) => {
                assert_eq!(refusal.code, RefusalCode::Unavailable);
                assert_eq!(refusal.retry_after_ms, 300);
            }
            Verdict::Pass => panic!("a stale copy vouched for a token"),
        }
    }
    assert_eq!(send_at(&mut auth, "", 1_000, NOW), Verdict::Pass);
    until.store(5_000, Ordering::Relaxed);
    assert_eq!(
        send_at(&mut auth, &t, 1_000, NOW),
        Verdict::Pass,
        "not counted against the source"
    );
    // A forged token is refused unavailable too, unread.
    assert_eq!(
        refused(send_at(&mut auth, "not a token", 5_000, NOW)).0,
        RefusalCode::Unavailable
    );
}
