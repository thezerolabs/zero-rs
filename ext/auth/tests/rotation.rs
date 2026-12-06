//! A token check takes new keys and revoked ids while it runs, as changes
//! sent to the checks of every edge core, and says what it granted the
//! last message it passed.

use std::time::Duration;

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, SetKeysError, TokenAuth, issue};
use zr_core::{RefusalCode, Timestamp};
use zr_gateway::{
    ChangeRefusal, Changed, Check, CheckCtx, ConnInfo, Ends, Grant, Message, Revoke, Verdict,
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

fn send(auth: &mut TokenAuth, credential: &str) -> Verdict {
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    let mut message = Message::query(1, "q", "k", "").with_credential(credential.to_string());
    auth.check(&mut message, &ctx)
}

fn detail(verdict: Verdict) -> String {
    match verdict {
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unauthorized);
            refusal.detail
        }
        Verdict::Pass => panic!("the credential passed"),
    }
}

#[test]
fn keys_sent_as_a_change_verify_tokens_made_under_them() {
    let old = Keys::new(1, &[0x11; 32]).unwrap();
    let new = Keys::new(2, &[0x22; 32]).unwrap();
    let mut both = old.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let mut auth = TokenAuth::new(old.clone());
    let under_new = token(&new, 7);
    assert_eq!(detail(send(&mut auth, &under_new)), "invalid credential");

    assert_eq!(
        auth.change(&both, NOW),
        Changed::Applied(Ends::Nothing),
        "the check takes keys, and removes none"
    );
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
    assert_eq!(
        send(&mut auth, &token(&old, 8)),
        Verdict::Pass,
        "the old key is still one of them"
    );
    // A key left out of the keys sent is refused from then on, and the
    // subscriptions under it are the ones to ask about.
    assert_eq!(
        auth.change(&new, NOW),
        Changed::Applied(Ends::Keys(vec![1]))
    );
    assert_eq!(
        detail(send(&mut auth, &token(&old, 9))),
        "invalid credential"
    );
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
    // A change of a type it does not know is not applied.
    assert_eq!(auth.change(&"keys", NOW), Changed::NotMine);
    assert_eq!(auth.change(&Timestamp(5), NOW), Changed::NotMine);
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
}

#[test]
fn a_revoke_sent_as_a_change_refuses_the_id_from_then_on() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone());
    let revoked = token(&keys, 7);
    assert_eq!(send(&mut auth, &revoked), Verdict::Pass);

    assert_eq!(
        auth.change(&Revoke::new([7; 16], Timestamp(NOW.0 + HOUR)), NOW),
        Changed::Applied(Ends::Nothing)
    );
    assert_eq!(auth.revoked(), 1);
    assert_eq!(detail(send(&mut auth, &revoked)), "revoked credential");
    assert_eq!(
        send(&mut auth, &token(&keys, 8)),
        Verdict::Pass,
        "another id passes"
    );
}

#[test]
fn the_grant_is_the_tokens_expiry_with_the_leeway_and_its_id() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(Duration::from_secs(30))
        .unwrap()
        .allow_anonymous(true);
    assert_eq!(auth.grant(), None, "nothing has passed yet");
    assert_eq!(send(&mut auth, &token(&keys, 7)), Verdict::Pass);
    assert_eq!(
        auth.grant(),
        Some(Grant::new(Timestamp(NOW.0 + HOUR + 30 * SECOND), Some([7; 16])).with_key(1)),
        "refused from the first time the check would refuse it"
    );
    // A token with no id, where none is required.
    let mut lenient = TokenAuth::new(keys.clone()).require_claims(false);
    let bare = issue(&keys, &Claims::new("bob", Timestamp(NOW.0 + 5)).unwrap());
    assert_eq!(send(&mut lenient, &bare), Verdict::Pass);
    assert_eq!(
        lenient.grant(),
        Some(Grant::new(Timestamp(NOW.0 + 5), None).with_key(1))
    );
    // An anonymous message is granted nothing that runs out.
    assert_eq!(send(&mut auth, ""), Verdict::Pass);
    assert_eq!(auth.grant(), None);
}

#[test]
fn a_grant_is_held_while_its_key_is_kept_and_its_id_is_not_revoked() {
    let old = Keys::new(1, &[0x11; 32]).unwrap();
    let new = Keys::new(2, &[0x22; 32]).unwrap();
    let mut both = old.clone();
    both.add(2, &[0x22; 32]).unwrap();
    let mut auth = TokenAuth::new(both);
    assert_eq!(send(&mut auth, &token(&old, 7)), Verdict::Pass);
    let under_old = auth.grant().unwrap();
    assert_eq!(under_old.key, Some(1), "the grant names the key");
    assert_eq!(send(&mut auth, &token(&new, 8)), Verdict::Pass);
    let under_new = auth.grant().unwrap();
    assert_eq!(under_new.key, Some(2));
    assert!(auth.holds(&under_old) && auth.holds(&under_new));

    // The key that signed the first token is removed: its grant is not
    // held any more, and the subscriptions made under it end.
    assert_eq!(
        auth.change(&new, NOW),
        Changed::Applied(Ends::Keys(vec![1]))
    );
    assert!(!auth.holds(&under_old), "its key is gone");
    assert!(auth.holds(&under_new));
    // The second token's id is revoked: its grant is not held either.
    assert_eq!(
        auth.change(&Revoke::new([8; 16], Timestamp(NOW.0 + HOUR)), NOW),
        Changed::Applied(Ends::Nothing)
    );
    assert!(!auth.holds(&under_new), "its id is revoked");
    // A grant that names neither a key nor an id is held whatever changes.
    assert!(auth.holds(&Grant::new(Timestamp(NOW.0 + HOUR), None)));
}

#[test]
fn keys_that_bind_a_held_id_to_another_secret_are_refused_and_change_nothing() {
    let held = Keys::new(1, &[0x11; 32]).unwrap();
    let rebound = Keys::new(1, &[0x99; 32]).unwrap();
    let mut auth = TokenAuth::new(held.clone());
    let under_held = token(&held, 7);
    assert_eq!(send(&mut auth, &under_held), Verdict::Pass);
    let grant = auth.grant().unwrap();

    // Key 1 with another secret: refused, by the call and as a change.
    assert_eq!(
        auth.set_keys(rebound.clone()),
        Err(SetKeysError::Rebound(1))
    );
    assert_eq!(
        SetKeysError::Rebound(1).to_string(),
        "key 1 is held with another secret: give the new secret a new id"
    );
    assert_eq!(
        auth.change(&rebound, NOW),
        Changed::Refused(ChangeRefusal::Rebound { key: 1 }),
        "not applied as a change, which says why"
    );
    // So also within a set that adds another key.
    let mut with_another = rebound.clone();
    with_another.add(2, &[0x22; 32]).unwrap();
    assert_eq!(
        auth.set_keys(with_another.clone()),
        Err(SetKeysError::Rebound(1))
    );
    assert_eq!(
        auth.change(&with_another, NOW),
        Changed::Refused(ChangeRefusal::Rebound { key: 1 })
    );
    // Nothing changed: the held key verifies, the new secret does not,
    // and a subscription made under the held key is still held.
    assert_eq!(send(&mut auth, &under_held), Verdict::Pass);
    assert_eq!(
        detail(send(&mut auth, &token(&rebound, 8))),
        "invalid credential"
    );
    assert!(auth.holds(&grant));

    // The same key again is taken, and so is a set that adds a key.
    assert_eq!(auth.set_keys(held.clone()), Ok(()));
    let mut both = held.clone();
    both.add(2, &[0x22; 32]).unwrap();
    assert_eq!(auth.change(&both, NOW), Changed::Applied(Ends::Nothing));
    assert_eq!(
        send(&mut auth, &token(&Keys::new(2, &[0x22; 32]).unwrap(), 9)),
        Verdict::Pass
    );
}
