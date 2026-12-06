//! The claims beside the principal: an audience, an id that can be revoked,
//! the time a token was issued with a cap on its lifetime, and a leeway for
//! clocks that differ. And what becomes of a token made before them.

use std::net::SocketAddr;
use std::time::Duration;

use zero_rs_auth::token::{MAX_AUDIENCE_LEN, TokenId};
use zero_rs_auth::{
    AudienceError, Claims, ClaimsError, Keys, LeewayError, MAX_LEEWAY, MAX_REVOKED, RevokeError,
    TokenAuth, TokenError, issue, verify,
};
use zr_core::{RefusalCode, Timestamp};
use zr_gateway::{
    ChangeRefusal, Changed, Check, CheckCtx, ConnInfo, Ends, Message, Revoke, Unrevoke, Verdict,
};

const SECRET: [u8; 32] = [0x07; 32];
const SECOND: u64 = 1_000_000_000;
const HOUR: u64 = 3_600 * SECOND;
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);
const ID_A: TokenId = TokenId::new([0xA1; 16]);
const ID_B: TokenId = TokenId::new([0xB2; 16]);

fn keys() -> Keys {
    Keys::new(3, &SECRET).unwrap()
}

fn at(offset: i64) -> Timestamp {
    Timestamp(NOW.0.checked_add_signed(offset).unwrap())
}

/// Claims with every claim a token must carry by default: an id and the
/// time it was issued, an hour ago, good for another hour.
fn claimed(principal: &str, id: TokenId) -> Claims {
    Claims::new(principal, at(HOUR as i64))
        .unwrap()
        .with_id(id)
        .with_issued_at(at(-(HOUR as i64)))
}

/// The listener named "orders", and another with no name.
fn orders() -> SocketAddr {
    "192.0.2.10:443".parse().unwrap()
}

fn unnamed() -> SocketAddr {
    "192.0.2.10:8443".parse().unwrap()
}

/// Has `auth` check a query carrying `token`, sent to the listener at
/// `local`, at wall-clock time `wall`.
fn check_on(auth: &mut TokenAuth, token: &str, local: SocketAddr, wall: Timestamp) -> Verdict {
    let mut conn = ConnInfo::memory(1);
    conn.local = local;
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall,
    };
    let mut message = Message::query(1, "q", "key", "").with_credential(token.to_string());
    auth.check(&mut message, &ctx)
}

fn check(auth: &mut TokenAuth, token: &str) -> Verdict {
    check_on(auth, token, unnamed(), NOW)
}

/// The detail of an unauthorized refusal.
fn refused(verdict: Verdict) -> String {
    match verdict {
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Unauthorized);
            refusal.detail
        }
        Verdict::Pass => panic!("the token passed"),
    }
}

#[test]
fn every_new_claim_round_trips() {
    let keys = keys();
    let claims = claimed("alice", ID_A)
        .with_audience("orders")
        .unwrap()
        .with_tenant("acme")
        .unwrap()
        .with_not_before(at(-60 * SECOND as i64));
    let token = issue(&keys, &claims);
    let read = verify(&keys, token.as_bytes(), NOW).unwrap();
    assert_eq!(read, claims);
    assert_eq!(read.id(), Some(ID_A));
    assert_eq!(read.issued_at(), Some(at(-(HOUR as i64))));
    assert_eq!(read.audience(), Some(&b"orders"[..]));
    assert_eq!(read.tenant(), Some(&b"acme"[..]));

    let bare = Claims::new("bob", at(1)).unwrap();
    assert_eq!(bare.id(), None);
    assert_eq!(bare.issued_at(), None);
    assert_eq!(bare.audience(), None);
}

#[test]
fn an_audience_has_the_limits_of_a_tenant() {
    let claims = Claims::new("p", at(1)).unwrap();
    assert_eq!(
        claims.clone().with_audience("").err(),
        Some(ClaimsError::Audience)
    );
    assert!(
        claims
            .clone()
            .with_audience(vec![b'a'; MAX_AUDIENCE_LEN])
            .is_ok()
    );
    assert_eq!(
        claims.with_audience(vec![b'a'; MAX_AUDIENCE_LEN + 1]).err(),
        Some(ClaimsError::Audience)
    );
    let auth = TokenAuth::new(keys());
    assert_eq!(
        auth.clone().audience(orders(), "").err(),
        Some(AudienceError::Name)
    );
    assert_eq!(
        auth.audience(orders(), vec![b'a'; MAX_AUDIENCE_LEN + 1])
            .err(),
        Some(AudienceError::Name)
    );
}

#[test]
fn a_token_for_another_audience_is_refused() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone())
        .audience(orders(), "orders")
        .unwrap();
    let for_orders = issue(
        &keys,
        &claimed("alice", ID_A).with_audience("orders").unwrap(),
    );
    let for_billing = issue(
        &keys,
        &claimed("alice", ID_A).with_audience("billing").unwrap(),
    );

    assert_eq!(
        check_on(&mut auth, &for_orders, orders(), NOW),
        Verdict::Pass
    );
    assert_eq!(
        refused(check_on(&mut auth, &for_billing, orders(), NOW)),
        "credential for another audience"
    );
    // A listener with no name is no token's audience.
    assert_eq!(
        refused(check_on(&mut auth, &for_orders, unnamed(), NOW)),
        "credential for another audience"
    );
    assert_eq!(
        verify(&keys, for_billing.as_bytes(), NOW).map(|c| c.principal().to_vec()),
        Ok(b"alice".to_vec()),
        "the token itself is genuine: only the listener refuses it"
    );
}

#[test]
fn a_listener_named_for_every_address_matches_by_port() {
    let keys = keys();
    let any: SocketAddr = "0.0.0.0:443".parse().unwrap();
    let mut auth = TokenAuth::new(keys.clone())
        .audience(any, "orders")
        .unwrap();
    let token = issue(
        &keys,
        &claimed("alice", ID_A).with_audience("orders").unwrap(),
    );
    assert_eq!(check_on(&mut auth, &token, orders(), NOW), Verdict::Pass);
    assert_eq!(
        refused(check_on(&mut auth, &token, unnamed(), NOW)),
        "credential for another audience"
    );
}

#[test]
fn the_most_exact_name_wins_and_port_0_names_every_listener() {
    let keys = keys();
    let every: SocketAddr = "[::]:0".parse().unwrap();
    let mut auth = TokenAuth::new(keys.clone())
        .audience(every, "shop")
        .unwrap()
        .audience("0.0.0.0:443".parse().unwrap(), "orders")
        .unwrap()
        .audience(orders(), "front")
        .unwrap();
    let for_ = |audience: &str| {
        issue(
            &keys,
            &claimed("alice", ID_A).with_audience(audience).unwrap(),
        )
    };
    let elsewhere: SocketAddr = "198.51.100.7:443".parse().unwrap();
    // An IPv4 client of a dual-stack listener arrives mapped into IPv6.
    let mapped: SocketAddr = "[::ffff:192.0.2.10]:443".parse().unwrap();
    for (local, name) in [
        (orders(), "front"),
        (mapped, "front"),
        (elsewhere, "orders"),
        (unnamed(), "shop"),
    ] {
        assert_eq!(
            check_on(&mut auth, &for_(name), local, NOW),
            Verdict::Pass,
            "{name} at {local}"
        );
        for other in ["front", "orders", "shop"]
            .into_iter()
            .filter(|o| *o != name)
        {
            assert_eq!(
                refused(check_on(&mut auth, &for_(other), local, NOW)),
                "credential for another audience",
                "{other} at {local}"
            );
        }
        // Every listener has a name, so a token must name one everywhere.
        assert_eq!(
            refused(check_on(
                &mut auth,
                &issue(&keys, &claimed("alice", ID_A)),
                local,
                NOW
            )),
            "credential without the required claims",
            "no audience at {local}"
        );
    }
}

#[test]
fn a_revoked_id_is_refused() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone());
    let a = issue(&keys, &claimed("alice", ID_A));
    let b = issue(&keys, &claimed("bob", ID_B));
    assert_eq!(check(&mut auth, &a), Verdict::Pass);

    auth.revoke(ID_A, at(HOUR as i64), NOW).unwrap();
    assert_eq!(auth.revoked(), 1);
    assert_eq!(refused(check(&mut auth, &a)), "revoked credential");
    assert_eq!(check(&mut auth, &b), Verdict::Pass);
}

#[test]
fn a_revoked_id_is_forgotten_once_its_token_would_have_expired() {
    let keys = keys();
    // With a cap, which ends the hold. Thirty minutes plus the leeway is
    // less than the hour given, so the hour is what counts.
    let mut auth = TokenAuth::new(keys.clone())
        .max_lifetime(Some(Duration::from_secs(30 * 60)))
        .leeway(Duration::from_secs(30))
        .unwrap();
    auth.revoke(ID_A, at(HOUR as i64), NOW).unwrap();
    // Revoking the same id again keeps one entry, until the later time.
    auth.revoke(ID_A, at(10), NOW).unwrap();
    assert_eq!(auth.revoked(), 1);
    // Still held at the token's expiry plus the leeway less a nanosecond,
    // while the token could still pass.
    auth.revoke(
        ID_B,
        at(2 * HOUR as i64),
        at((HOUR + 30 * SECOND) as i64 - 1),
    )
    .unwrap();
    assert_eq!(auth.revoked(), 2);
    // Gone from then on.
    auth.revoke(ID_B, at(2 * HOUR as i64), at((HOUR + 30 * SECOND) as i64))
        .unwrap();
    assert_eq!(auth.revoked(), 1);
}

#[test]
fn a_full_set_of_revoked_ids_refuses_another_and_keeps_every_one_it_holds() {
    // With a cap, under which the ids run out.
    let mut auth = TokenAuth::new(keys()).max_lifetime(Some(Duration::from_secs(30 * 60)));
    for i in 0..MAX_REVOKED as u64 {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&i.to_be_bytes());
        auth.revoke(TokenId::new(id), at(HOUR as i64), NOW).unwrap();
    }
    assert_eq!(auth.revoked(), MAX_REVOKED);
    assert_eq!(
        auth.revoke(ID_A, at(HOUR as i64), NOW),
        Err(RevokeError::Full)
    );
    assert_eq!(auth.revoked(), MAX_REVOKED);
    // Once the entries have run out, there is room again.
    auth.revoke(ID_A, at(2 * HOUR as i64), at(HOUR as i64))
        .unwrap();
    assert_eq!(auth.revoked(), 1);
}

#[test]
fn without_a_cap_a_full_set_of_revoked_ids_stays_full_until_one_is_unrevoked() {
    let mut auth = TokenAuth::new(keys());
    let nth = |i: u64| {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&i.to_be_bytes());
        TokenId::new(id)
    };
    for i in 0..MAX_REVOKED as u64 {
        auth.revoke(nth(i), at(HOUR as i64), NOW).unwrap();
    }
    // Without a cap a token may live for ever, so no id runs out: long
    // after every time given, the set is still full.
    let much_later = at(1_000 * HOUR as i64);
    assert_eq!(
        auth.revoke(ID_A, at(1_001 * HOUR as i64), much_later),
        Err(RevokeError::Full)
    );
    assert_eq!(
        auth.change(
            &Revoke::new(*ID_A.as_bytes(), at(1_001 * HOUR as i64)),
            much_later
        ),
        Changed::Refused(ChangeRefusal::Full),
        "nor is it applied as a change, which says why"
    );
    assert_eq!(auth.revoked(), MAX_REVOKED);
    // An id unrevoked makes room for one.
    assert!(auth.unrevoke(nth(5)));
    assert!(!auth.unrevoke(nth(5)), "it is held no longer");
    auth.revoke(ID_A, at(1_001 * HOUR as i64), much_later)
        .unwrap();
    assert_eq!(auth.revoked(), MAX_REVOKED);
    assert_eq!(
        auth.revoke(ID_B, at(1_001 * HOUR as i64), much_later),
        Err(RevokeError::Full)
    );
}

#[test]
fn a_lifetime_past_the_cap_is_refused() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone()).max_lifetime(Some(Duration::from_secs(3_600)));
    let issued = at(-(30 * SECOND as i64));
    let within = Claims::new("alice", Timestamp(issued.0 + HOUR))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(issued);
    let past = Claims::new("alice", Timestamp(issued.0 + HOUR + 1))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(issued);
    assert_eq!(check(&mut auth, &issue(&keys, &within)), Verdict::Pass);
    assert_eq!(
        refused(check(&mut auth, &issue(&keys, &past))),
        "credential lives too long"
    );
    // Without the cap the same token passes.
    let mut uncapped = TokenAuth::new(keys.clone());
    assert_eq!(check(&mut uncapped, &issue(&keys, &past)), Verdict::Pass);
}

#[test]
fn a_token_with_more_life_left_than_the_cap_is_refused_whenever_it_says_it_was_issued() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone())
        .max_lifetime(Some(Duration::from_secs(3_600)))
        .require_claims(false);
    // Issued, it says, in an hour: an hour of lifetime, two hours left.
    // A token that says it was issued later than now is refused for that
    // alone, before the cap is looked at.
    let ahead = Claims::new("alice", at(2 * HOUR as i64))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(at(HOUR as i64));
    assert_eq!(
        refused(check(&mut auth, &issue(&keys, &ahead))),
        "invalid credential"
    );
    // A token that does not say when it was issued is judged by what it
    // has left.
    let old = Claims::new("alice", at(HOUR as i64 + 1)).unwrap();
    assert_eq!(
        refused(check(&mut auth, &issue(&keys, &old))),
        "credential lives too long"
    );
    let short = Claims::new("alice", at(HOUR as i64)).unwrap();
    assert_eq!(check(&mut auth, &issue(&keys, &short)), Verdict::Pass);
}

#[test]
fn a_token_just_inside_the_leeway_is_accepted() {
    let keys = keys();
    let leeway = 30 * SECOND;
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(Duration::from_secs(30))
        .unwrap();
    let expired = Claims::new("alice", NOW)
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(at(-(HOUR as i64)));
    let token = issue(&keys, &expired);
    let inside = at(leeway as i64 - 1);
    assert_eq!(
        check_on(&mut auth, &token, unnamed(), inside),
        Verdict::Pass
    );
    assert_eq!(
        refused(check_on(&mut auth, &token, unnamed(), at(leeway as i64))),
        "expired credential"
    );
    // A not-before time that is the leeway away is already good.
    let early = claimed("alice", ID_A).with_not_before(at(leeway as i64));
    assert_eq!(check(&mut auth, &issue(&keys, &early)), Verdict::Pass);
    let too_early = claimed("alice", ID_A).with_not_before(at(leeway as i64 + 1));
    assert_eq!(
        refused(check(&mut auth, &issue(&keys, &too_early))),
        "invalid credential"
    );
    // With no leeway, the times are exact, as before.
    let mut exact = TokenAuth::new(keys.clone());
    assert_eq!(
        refused(check_on(&mut exact, &token, unnamed(), NOW)),
        "expired credential"
    );
}

#[test]
fn the_extremes_of_time_do_not_wrap_under_a_leeway_and_a_cap() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(MAX_LEEWAY)
        .unwrap()
        .max_lifetime(Some(Duration::MAX));
    let never = Claims::new("alice", Timestamp(u64::MAX))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(Timestamp(0));
    let token = issue(&keys, &never);
    assert_eq!(
        check_on(&mut auth, &token, unnamed(), Timestamp(u64::MAX - 1)),
        Verdict::Pass
    );
    auth.revoke(ID_B, Timestamp(u64::MAX), Timestamp(u64::MAX - 1))
        .unwrap();
    assert_eq!(auth.revoked(), 1);
}

#[test]
fn a_revoke_until_a_time_that_has_passed_is_refused() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone());
    let token = issue(&keys, &claimed("alice", ID_A));
    for until in [NOW, at(-1), Timestamp(0)] {
        assert_eq!(
            auth.revoke(ID_A, until, NOW),
            Err(RevokeError::Passed),
            "{until:?}"
        );
    }
    assert_eq!(
        auth.change(&Revoke::new(*ID_A.as_bytes(), NOW), NOW),
        Changed::Refused(ChangeRefusal::Passed),
        "nor is it applied as a change, which says why"
    );
    assert_eq!(auth.revoked(), 0);
    // A time still to come is taken.
    auth.revoke(ID_A, at(1), NOW).unwrap();
    assert_eq!(refused(check(&mut auth, &token)), "revoked credential");
}

#[test]
fn a_revoke_until_a_time_is_refused_only_once_the_leeway_after_it_has_passed() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(Duration::from_secs(30))
        .unwrap();
    let token = issue(&keys, &claimed("alice", ID_A));
    // A token that expired then passes until then plus the leeway: up to
    // now, it has passed.
    for until in [at(-30 * SECOND as i64), at(-31 * SECOND as i64)] {
        assert_eq!(
            auth.revoke(ID_A, until, NOW),
            Err(RevokeError::Passed),
            "{until:?}"
        );
    }
    assert_eq!(
        auth.change(&Revoke::new(*ID_A.as_bytes(), at(-30 * SECOND as i64)), NOW),
        Changed::Refused(ChangeRefusal::Passed)
    );
    assert_eq!(auth.revoked(), 0);
    // A nanosecond later it could still pass now, so the time is taken,
    // as the time given and as a change.
    auth.revoke(ID_A, at(-30 * SECOND as i64 + 1), NOW).unwrap();
    assert_eq!(refused(check(&mut auth, &token)), "revoked credential");
    assert_eq!(
        auth.change(
            &Revoke::new(*ID_B.as_bytes(), at(-30 * SECOND as i64 + 1)),
            NOW
        ),
        Changed::Applied(Ends::Nothing),
        "the gateway ends the subscriptions under a revoked id itself"
    );
    assert_eq!(auth.revoked(), 2);
}

#[test]
fn with_a_cap_a_revoked_id_is_held_for_the_cap_whatever_time_is_given() {
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone()).max_lifetime(Some(Duration::from_secs(3_600)));
    // Issued now, good for fifty minutes: within the cap.
    let claims = Claims::new("alice", at(50 * 60 * SECOND as i64))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(NOW);
    let token = issue(&keys, &claims);
    // The time given is far earlier than the token's expiry.
    auth.revoke(ID_A, at(10 * SECOND as i64), NOW).unwrap();
    // Twenty seconds on, another revoke forgets the ids whose time has
    // passed: the first is held for the cap, and the token is refused.
    let later = at(20 * SECOND as i64);
    auth.revoke(ID_B, at(HOUR as i64), later).unwrap();
    assert_eq!(auth.revoked(), 2, "the first id is held for the cap");
    assert_eq!(
        refused(check_on(&mut auth, &token, unnamed(), later)),
        "revoked credential"
    );
    // Once the cap has passed since the revoke, no token issued before it
    // can pass, and the id goes.
    auth.revoke(ID_B, at(2 * HOUR as i64), at(HOUR as i64))
        .unwrap();
    assert_eq!(auth.revoked(), 1);
}

#[test]
fn with_a_cap_a_revoked_id_is_held_on_every_check_while_a_token_valid_at_the_revoke_can_pass() {
    let keys = keys();
    let cap = HOUR;
    let leeway = 30 * SECOND;
    let fresh = TokenAuth::new(keys.clone())
        .max_lifetime(Some(Duration::from_secs(3_600)))
        .leeway(Duration::from_secs(30))
        .unwrap();
    // The longest-lived token that passes now: it says it was issued the
    // leeway from now, and lives for the cap from then. It passes until
    // its expiry plus the leeway: now plus the cap plus twice the leeway.
    let claims = Claims::new("alice", at((leeway + cap) as i64))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(at(leeway as i64));
    let token = issue(&keys, &claims);
    assert_eq!(check(&mut fresh.clone(), &token), Verdict::Pass);
    let last = at((cap + 2 * leeway) as i64 - 1);
    assert_eq!(
        check_on(&mut fresh.clone(), &token, unnamed(), last),
        Verdict::Pass
    );

    // Two checks, as on two edges, take the revoke, with a time given far
    // earlier than the token's expiry. Only the first sees the token.
    let mut seen = fresh.clone();
    let mut unseen = fresh;
    for auth in [&mut seen, &mut unseen] {
        auth.revoke(ID_A, at(10 * SECOND as i64), NOW).unwrap();
    }
    assert_eq!(refused(check(&mut seen, &token)), "revoked credential");
    // At the last moment the token could pass, another revoke forgets the
    // ids that have run out: on both checks the first is still held, and
    // the token is refused.
    for auth in [&mut seen, &mut unseen] {
        auth.revoke(ID_B, at(10 * HOUR as i64), last).unwrap();
        assert_eq!(auth.revoked(), 2, "the first id is held");
        assert_eq!(
            refused(check_on(auth, &token, unnamed(), last)),
            "revoked credential"
        );
    }
    // From then on no token valid at the revoke can pass, and the id goes.
    let after = at((cap + 2 * leeway) as i64);
    for auth in [&mut seen, &mut unseen] {
        auth.revoke(ID_B, at(10 * HOUR as i64), after).unwrap();
        assert_eq!(auth.revoked(), 1);
        assert_eq!(
            refused(check_on(auth, &token, unnamed(), after)),
            "expired credential"
        );
    }
}

#[test]
fn without_a_cap_a_revoked_id_is_held_on_every_check_until_it_is_unrevoked() {
    let keys = keys();
    // Good for a thousand hours; no cap is set.
    let claims = Claims::new("alice", at(1_000 * HOUR as i64))
        .unwrap()
        .with_id(ID_A)
        .with_issued_at(NOW);
    let token = issue(&keys, &claims);
    let fresh = TokenAuth::new(keys.clone());
    // Two checks, as on two edges, take the revoke, with a time given far
    // earlier than the token's expiry. Only the first sees the token.
    let mut seen = fresh.clone();
    let mut unseen = fresh;
    for auth in [&mut seen, &mut unseen] {
        auth.revoke(ID_A, at(10 * SECOND as i64), NOW).unwrap();
    }
    assert_eq!(refused(check(&mut seen, &token)), "revoked credential");
    // Long after the time given, another revoke forgets the ids that have
    // run out: none has, on either check, and the token is refused.
    let later = at(500 * HOUR as i64);
    for auth in [&mut seen, &mut unseen] {
        auth.revoke(ID_B, at(600 * HOUR as i64), later).unwrap();
        assert_eq!(auth.revoked(), 2, "the first id is held");
        assert_eq!(
            refused(check_on(auth, &token, unnamed(), later)),
            "revoked credential"
        );
    }
    // Unrevoked, by a call or as a change, the token passes again.
    assert!(unseen.unrevoke(ID_A));
    assert!(!unseen.unrevoke(ID_A), "it is held no longer");
    assert_eq!(
        seen.change(&Unrevoke::new(*ID_A.as_bytes()), later),
        Changed::Applied(Ends::Nothing)
    );
    assert_eq!(
        seen.change(&Unrevoke::new(*ID_A.as_bytes()), later),
        Changed::Applied(Ends::Nothing),
        "an unrevoke of an id not held is taken, so that it can be sent again"
    );
    for auth in [&mut seen, &mut unseen] {
        assert_eq!(auth.revoked(), 1);
        assert_eq!(check_on(auth, &token, unnamed(), later), Verdict::Pass);
    }
}

#[test]
fn a_token_that_says_it_was_issued_later_than_the_leeway_allows_is_refused() {
    let keys = keys();
    let leeway = 30 * SECOND;
    let mut auth = TokenAuth::new(keys.clone())
        .leeway(Duration::from_secs(30))
        .unwrap();
    let issued = |when: Timestamp| {
        issue(
            &keys,
            &Claims::new("alice", at(HOUR as i64))
                .unwrap()
                .with_id(ID_A)
                .with_issued_at(when),
        )
    };
    assert_eq!(check(&mut auth, &issued(at(leeway as i64))), Verdict::Pass);
    assert_eq!(
        refused(check(&mut auth, &issued(at(leeway as i64 + 1)))),
        "invalid credential"
    );
    // With no leeway, a nanosecond later than now is too late, and `verify`
    // says why.
    let mut exact = TokenAuth::new(keys.clone());
    assert_eq!(check(&mut exact, &issued(NOW)), Verdict::Pass);
    assert_eq!(
        refused(check(&mut exact, &issued(at(1)))),
        "invalid credential"
    );
    assert_eq!(
        verify(&keys, issued(at(1)).as_bytes(), NOW),
        Err(TokenError::IssuedLater)
    );
    assert!(verify(&keys, issued(NOW).as_bytes(), NOW).is_ok());
}

#[test]
fn a_leeway_longer_than_five_minutes_is_refused() {
    assert_eq!(MAX_LEEWAY, Duration::from_secs(300));
    assert!(TokenAuth::new(keys()).leeway(MAX_LEEWAY).is_ok());
    for leeway in [
        MAX_LEEWAY + Duration::from_nanos(1),
        Duration::from_secs(3_600),
        Duration::MAX,
    ] {
        assert_eq!(
            TokenAuth::new(keys()).leeway(leeway).err(),
            Some(LeewayError::TooLong),
            "{leeway:?}"
        );
    }
}

/// Tokens made by zero-rs 0.2's own `issue`, under key 3 with the secret
/// `[0x07; 32]`: "alice", good until 2033-05-18 (2e18 ns after the epoch),
/// and the same with the tenant "acme" and a not-before time of 2001-09-09
/// (1e18 ns). Captured by running 0.2's code; see the decisions file.
const MADE_BY_0_2: &str = "AQAAAAMAG8FtZ07IAAAFYWxpY2X5Ln_qYi9AWoSSd1XqJTtKLJnMCgwJ4ZP6HHhGb_UrPQ";
const MADE_BY_0_2_FULL: &str =
    "AQAAAAMDG8FtZ07IAAAN4Lazp2QAAAVhbGljZQRhY21lNs9fyg5DxczA7aReIJ17wLcWJjB7VyBxu7GA_nIUadM";

#[test]
fn a_token_made_by_zero_rs_0_2_reads_as_it_did_and_is_refused_by_default() {
    let keys = keys();
    let expires = Timestamp(2_000_000_000_000_000_000);
    let plain = Claims::new("alice", expires).unwrap();
    let full = plain
        .clone()
        .with_tenant("acme")
        .unwrap()
        .with_not_before(Timestamp(1_000_000_000_000_000_000));
    // The format did not change for a token without the new claims: the
    // same claims make the same text, and it reads as the same claims.
    assert_eq!(issue(&keys, &plain), MADE_BY_0_2);
    assert_eq!(issue(&keys, &full), MADE_BY_0_2_FULL);
    assert_eq!(verify(&keys, MADE_BY_0_2.as_bytes(), NOW), Ok(plain));
    assert_eq!(verify(&keys, MADE_BY_0_2_FULL.as_bytes(), NOW), Ok(full));

    // The check refuses it by default: it has no id, so it could not be
    // revoked, and no issue time, so its lifetime cannot be capped.
    let mut strict = TokenAuth::new(keys.clone());
    for token in [MADE_BY_0_2, MADE_BY_0_2_FULL] {
        assert_eq!(
            refused(check(&mut strict, token)),
            "credential without the required claims"
        );
    }

    // A server that still takes them says so.
    let mut lenient = TokenAuth::new(keys.clone()).require_claims(false);
    let mut message =
        Message::query(1, "q", "key", "").with_credential(MADE_BY_0_2_FULL.to_string());
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    assert_eq!(lenient.check(&mut message, &ctx), Verdict::Pass);
    assert_eq!(&message.principal[..], b"alice");
    assert_eq!(&message.tenant[..], b"acme");
}

#[test]
fn by_default_a_token_needs_an_id_and_an_issue_time_and_an_audience_where_the_listener_has_a_name()
{
    let keys = keys();
    let mut auth = TokenAuth::new(keys.clone())
        .audience(orders(), "orders")
        .unwrap();
    let no_id = Claims::new("alice", at(HOUR as i64))
        .unwrap()
        .with_issued_at(NOW);
    let no_issue_time = Claims::new("alice", at(HOUR as i64)).unwrap().with_id(ID_A);
    for claims in [no_id, no_issue_time] {
        assert_eq!(
            refused(check(&mut auth, &issue(&keys, &claims))),
            "credential without the required claims"
        );
    }
    let no_audience = issue(&keys, &claimed("alice", ID_A));
    assert_eq!(
        check_on(&mut auth, &no_audience, unnamed(), NOW),
        Verdict::Pass
    );
    assert_eq!(
        refused(check_on(&mut auth, &no_audience, orders(), NOW)),
        "credential without the required claims"
    );
    // When old tokens are taken, a claim that is there is still checked.
    let mut lenient = TokenAuth::new(keys.clone())
        .audience(orders(), "orders")
        .unwrap()
        .require_claims(false);
    assert_eq!(
        check_on(&mut lenient, &no_audience, orders(), NOW),
        Verdict::Pass
    );
    let for_billing = issue(
        &keys,
        &claimed("alice", ID_A).with_audience("billing").unwrap(),
    );
    assert_eq!(
        refused(check_on(&mut lenient, &for_billing, orders(), NOW)),
        "credential for another audience"
    );
    lenient.revoke(ID_A, at(HOUR as i64), NOW).unwrap();
    assert_eq!(
        refused(check_on(&mut lenient, &no_audience, orders(), NOW)),
        "revoked credential"
    );
}

#[test]
fn the_new_refusals_are_told_apart_for_the_logs() {
    let keys = keys();
    // `verify` itself checks the signature and the times only: the rules
    // of a listener are the check's.
    let token = issue(
        &keys,
        &claimed("alice", ID_A).with_audience("billing").unwrap(),
    );
    assert!(verify(&keys, token.as_bytes(), NOW).is_ok());
    let errors = [
        TokenError::WrongAudience,
        TokenError::Revoked,
        TokenError::TooLongLived,
        TokenError::MissingClaims,
    ];
    let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
    for (i, text) in shown.iter().enumerate() {
        assert!(!text.is_empty());
        assert!(!shown[..i].contains(text), "{text} said twice");
    }
}
