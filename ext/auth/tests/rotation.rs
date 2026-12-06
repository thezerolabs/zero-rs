//! A token check takes new keys and revoked ids while it runs, as changes
//! sent to the checks of every edge core, and says what it granted the
//! last message it passed.

use std::time::Duration;

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
use zr_core::{RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, ConnInfo, Grant, Message, Revoke, Verdict};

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

    assert!(auth.change(&both, NOW), "the check takes keys");
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
    assert_eq!(
        send(&mut auth, &token(&old, 8)),
        Verdict::Pass,
        "the old key is still one of them"
    );
    // A key left out of the keys sent is refused from then on.
    assert!(auth.change(&new, NOW));
    assert_eq!(
        detail(send(&mut auth, &token(&old, 9))),
        "invalid credential"
    );
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
    // A change of a type it does not know is not applied.
    assert!(!auth.change(&"keys", NOW));
    assert!(!auth.change(&Timestamp(5), NOW));
    assert_eq!(send(&mut auth, &under_new), Verdict::Pass);
}

#[test]
fn a_revoke_sent_as_a_change_refuses_the_id_from_then_on() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let mut auth = TokenAuth::new(keys.clone());
    let revoked = token(&keys, 7);
    assert_eq!(send(&mut auth, &revoked), Verdict::Pass);

    assert!(auth.change(&Revoke::new([7; 16], Timestamp(NOW.0 + HOUR)), NOW));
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
    assert!(auth.change(&new, NOW));
    assert!(!auth.holds(&under_old), "its key is gone");
    assert!(auth.holds(&under_new));
    // The second token's id is revoked: its grant is not held either.
    assert!(auth.change(&Revoke::new([8; 16], Timestamp(NOW.0 + HOUR)), NOW));
    assert!(!auth.holds(&under_new), "its id is revoked");
    // A grant that names neither a key nor an id is held whatever changes.
    assert!(auth.holds(&Grant::new(Timestamp(NOW.0 + HOUR), None)));
}
