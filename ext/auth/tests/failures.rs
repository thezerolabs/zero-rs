//! The count of failed credentials, as the token check keeps it.

use zero_rs_auth::{
    Claims, DEFAULT_FAILURE_LIMIT, DEFAULT_MAX_SOURCES, FailureLimit, Keys, MAX_SOURCES, TokenAuth,
    TokenId, issue,
};
use zr_core::{Nanos, Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Slot, Verdict};

const SECRET: [u8; 32] = [0x11; 32];
const OTHER_SECRET: [u8; 32] = [0x22; 32];
const WALL: Timestamp = Timestamp(1_000_000);
const LATER: Timestamp = Timestamp(2_000_000);
const MILLI: Nanos = 1_000_000;
const SECOND: Nanos = 1_000_000_000;

/// The address most of these tests send from.
const HOST: &str = "192.0.2.1:4000";

fn keys() -> Keys {
    Keys::new(1, &SECRET).unwrap()
}

/// Claims for "alice", with the id and the issue time the check requires by
/// default.
fn alice() -> Claims {
    Claims::new("alice", LATER)
        .unwrap()
        .with_id(TokenId::new([0xA1; 16]))
        .with_issued_at(Timestamp(0))
}

/// A token the check accepts.
fn good() -> String {
    issue(&keys(), &alice())
}

/// A well-formed token under the right key id, signed with a secret the
/// check does not hold.
fn forged() -> String {
    issue(&Keys::new(1, &OTHER_SECRET).unwrap(), &alice())
}

/// What became of a message.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// It passed as "alice".
    Passed,
    /// It passed with no principal.
    Anonymous,
    /// Refused: "invalid credential".
    Invalid,
    /// Refused: "expired credential".
    Expired,
    /// Refused: "credential required".
    Missing,
    /// Refused unread as rate limited, with this many milliseconds to wait.
    TurnedAway(u32),
}

/// Sends one query with `credential` from the address `peer` at monotonic
/// time `now`.
fn send(auth: &mut TokenAuth, credential: &str, peer: &str, now: Nanos) -> Outcome {
    let mut conn = ConnInfo::memory(1);
    conn.peer = peer.parse().unwrap();
    let ctx = CheckCtx {
        conn: &conn,
        now,
        wall: WALL,
    };
    let mut message = Message::query(1, "q", "key", "").with_credential(credential.to_string());
    let refusal = match auth.check(&mut message, &ctx) {
        Verdict::Pass if message.principal.is_empty() => return Outcome::Anonymous,
        Verdict::Pass => {
            assert_eq!(&message.principal[..], b"alice");
            return Outcome::Passed;
        }
        Verdict::Refuse(refusal) => refusal,
    };
    assert!(message.principal.is_empty());
    assert!(message.tenant.is_empty());
    match (refusal.code, refusal.detail.as_str()) {
        (RefusalCode::RateLimited, "too many failed credentials") => {
            Outcome::TurnedAway(refusal.retry_after_ms)
        }
        (RefusalCode::Unauthorized, detail) => {
            assert_eq!(refusal.retry_after_ms, 0);
            match detail {
                "invalid credential" => Outcome::Invalid,
                "expired credential" => Outcome::Expired,
                "credential required" => Outcome::Missing,
                other => panic!("an unexpected detail: {other:?}"),
            }
        }
        other => panic!("an unexpected refusal: {other:?}"),
    }
}

/// Sends forged tokens from `peer` at `now` until one is turned away.
/// Returns how many were read first.
fn spend(auth: &mut TokenAuth, peer: &str, now: Nanos) -> u32 {
    let forged = forged();
    let mut read = 0;
    while send(auth, &forged, peer, now) == Outcome::Invalid {
        read += 1;
    }
    read
}

#[test]
fn a_host_may_fail_a_hundred_times_at_once_and_ten_times_a_second_after_that() {
    let mut auth = TokenAuth::new(keys());
    let forged = forged();
    for _ in 0..100 {
        assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::Invalid);
    }
    assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::TurnedAway(100));
    assert_eq!(
        send(&mut auth, &forged, HOST, 99 * MILLI),
        Outcome::TurnedAway(1)
    );
    // A tenth of a second on, one is read, and the next waits as long again.
    assert_eq!(
        send(&mut auth, &forged, HOST, 100 * MILLI),
        Outcome::Invalid
    );
    assert_eq!(
        send(&mut auth, &forged, HOST, 100 * MILLI),
        Outcome::TurnedAway(100)
    );
    // Over the next ten seconds a hundred are read, however many are sent.
    let mut read = 0;
    for sent in 1..=100_000u64 {
        if send(&mut auth, &forged, HOST, 100 * MILLI + sent * 100_000) == Outcome::Invalid {
            read += 1;
        }
    }
    assert_eq!(read, 100);
    assert_eq!(auth.sources(), 1);
}

#[test]
fn a_good_credential_from_a_host_being_turned_away_waits_for_the_next_reading() {
    let mut auth = TokenAuth::new(keys());
    let (good, forged) = (good(), forged());
    assert_eq!(spend(&mut auth, HOST, 0), 100);
    assert_eq!(send(&mut auth, &good, HOST, 0), Outcome::TurnedAway(100));
    assert_eq!(
        send(&mut auth, &good, HOST, 100 * MILLI - 1),
        Outcome::TurnedAway(1)
    );
    assert_eq!(send(&mut auth, &good, HOST, 100 * MILLI), Outcome::Passed);
    // A credential that passes takes nothing, so any number pass from here.
    for _ in 0..1_000 {
        assert_eq!(send(&mut auth, &good, HOST, 100 * MILLI), Outcome::Passed);
    }
    // And the one failure that came back is still all there is.
    assert_eq!(
        send(&mut auth, &forged, HOST, 100 * MILLI),
        Outcome::Invalid
    );
    assert_eq!(
        send(&mut auth, &forged, HOST, 100 * MILLI),
        Outcome::TurnedAway(100)
    );
    assert_eq!(
        send(&mut auth, &good, HOST, 100 * MILLI),
        Outcome::TurnedAway(100)
    );
}

#[test]
fn a_credential_that_passes_gives_no_failure_back() {
    let mut auth = TokenAuth::new(keys());
    let (good, forged) = (good(), forged());
    for _ in 0..99 {
        assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::Invalid);
    }
    for _ in 0..1_000 {
        assert_eq!(send(&mut auth, &good, HOST, 0), Outcome::Passed);
    }
    assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::Invalid);
    assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::TurnedAway(100));
}

#[test]
fn credentials_that_are_turned_away_do_not_put_off_the_next_reading() {
    let mut auth = TokenAuth::new(keys());
    let (good, forged) = (good(), forged());
    spend(&mut auth, HOST, 0);
    // 10,000 more in the tenth of a second the host has to wait.
    for sent in 0..10_000u64 {
        let outcome = send(&mut auth, &forged, HOST, sent * 9_999);
        assert!(matches!(outcome, Outcome::TurnedAway(_)), "{outcome:?}");
    }
    assert_eq!(send(&mut auth, &good, HOST, 100 * MILLI), Outcome::Passed);
}

#[test]
fn each_host_has_its_own_count() {
    let mut auth = TokenAuth::new(keys());
    let (good, forged) = (good(), forged());
    spend(&mut auth, "192.0.2.1:4000", 0);
    // Another port of the address is the same host.
    assert_eq!(
        send(&mut auth, &good, "192.0.2.1:5000", 0),
        Outcome::TurnedAway(100)
    );
    // So is the address seen through an IPv6 socket.
    assert_eq!(
        send(&mut auth, &good, "[::ffff:192.0.2.1]:4000", 0),
        Outcome::TurnedAway(100)
    );
    // The address next to it is another host.
    assert_eq!(
        send(&mut auth, &forged, "192.0.2.2:4000", 0),
        Outcome::Invalid
    );
    assert_eq!(send(&mut auth, &good, "192.0.2.2:4000", 0), Outcome::Passed);

    // An IPv6 host is the first 64 bits of its address.
    spend(&mut auth, "[2001:db8:0:1::1]:4000", 0);
    assert_eq!(
        send(&mut auth, &good, "[2001:db8:0:1:ffff::2]:9", 0),
        Outcome::TurnedAway(100)
    );
    assert_eq!(
        send(&mut auth, &good, "[2001:db8:0:2::1]:4000", 0),
        Outcome::Passed
    );
    assert_eq!(auth.sources(), 3);
}

#[test]
fn a_message_without_a_credential_is_neither_counted_nor_turned_away() {
    let mut auth = TokenAuth::new(keys());
    for _ in 0..1_000 {
        assert_eq!(send(&mut auth, "", HOST, 0), Outcome::Missing);
    }
    assert_eq!(auth.sources(), 0);
    assert_eq!(send(&mut auth, &good(), HOST, 0), Outcome::Passed);

    spend(&mut auth, HOST, 0);
    assert_eq!(send(&mut auth, "", HOST, 0), Outcome::Missing);
    let mut auth = auth.allow_anonymous(true);
    assert_eq!(send(&mut auth, "", HOST, 0), Outcome::Anonymous);
    assert_eq!(send(&mut auth, &good(), HOST, 0), Outcome::TurnedAway(100));
}

#[test]
fn every_kind_of_refused_credential_is_counted() {
    let unknown_key = issue(&Keys::new(9, &SECRET).unwrap(), &alice());
    let expired = issue(&keys(), &Claims::new("alice", Timestamp(10)).unwrap());
    let not_yet = issue(&keys(), &alice().with_not_before(Timestamp(WALL.0 + 1)));
    let kinds = [
        ("garbage", "garbage".to_string(), Outcome::Invalid),
        ("too long", "A".repeat(4_000), Outcome::Invalid),
        ("an empty token", "Bearer ".to_string(), Outcome::Invalid),
        ("unknown key", unknown_key, Outcome::Invalid),
        ("forged", forged(), Outcome::Invalid),
        ("not valid yet", not_yet, Outcome::Invalid),
        ("expired", expired, Outcome::Expired),
    ];
    for (what, credential, outcome) in kinds {
        let mut auth = TokenAuth::new(keys()).failure_limit(Some(FailureLimit::new(0, 2)));
        assert_eq!(send(&mut auth, &credential, HOST, 0), outcome, "{what}");
        assert_eq!(send(&mut auth, &credential, HOST, 0), outcome, "{what}");
        assert_eq!(
            send(&mut auth, &credential, HOST, 0),
            Outcome::TurnedAway(0),
            "{what}"
        );
        assert_eq!(auth.sources(), 1, "{what}");
    }
}

#[test]
fn a_rate_of_zero_never_reads_a_host_again_once_its_burst_is_spent() {
    let mut auth = TokenAuth::new(keys()).failure_limit(Some(FailureLimit::new(0, 3)));
    assert_eq!(spend(&mut auth, HOST, 0), 3);
    for now in [0, SECOND, 86_400 * SECOND, u64::MAX] {
        assert_eq!(send(&mut auth, &good(), HOST, now), Outcome::TurnedAway(0));
    }
    assert_eq!(
        send(&mut auth, &good(), "192.0.2.2:4000", 0),
        Outcome::Passed
    );
}

#[test]
fn a_burst_of_zero_reads_no_credential_at_all() {
    let mut auth = TokenAuth::new(keys()).failure_limit(Some(FailureLimit::new(10, 0)));
    for now in [0, SECOND, u64::MAX] {
        assert_eq!(send(&mut auth, &good(), HOST, now), Outcome::TurnedAway(0));
    }
    assert_eq!(send(&mut auth, "", HOST, 0), Outcome::Missing);
    assert_eq!(auth.sources(), 0);
}

#[test]
fn with_the_count_switched_off_every_credential_is_read() {
    let mut auth = TokenAuth::new(keys()).failure_limit(None);
    let forged = forged();
    for _ in 0..1_000 {
        assert_eq!(send(&mut auth, &forged, HOST, 0), Outcome::Invalid);
    }
    assert_eq!(auth.sources(), 0);
    assert_eq!(send(&mut auth, &good(), HOST, 0), Outcome::Passed);
}

#[test]
fn a_full_table_never_turns_away_a_host_it_holds_no_count_for() {
    let mut auth = TokenAuth::new(keys())
        .failure_limit(Some(FailureLimit::new(1, 1)))
        .max_sources(4);
    let (good, forged) = (good(), forged());
    let host = |i: u8| format!("198.51.100.{i}:4000");
    for i in 1..=4 {
        assert_eq!(send(&mut auth, &forged, &host(i), 0), Outcome::Invalid);
        assert_eq!(
            send(&mut auth, &forged, &host(i), 0),
            Outcome::TurnedAway(1_000)
        );
    }
    assert_eq!(auth.sources(), 4);

    // A fifth host fails while none of the four has its failure back. There
    // is no place for it, so its failures go uncounted and its credentials
    // go on being read.
    for _ in 0..10 {
        assert_eq!(send(&mut auth, &forged, &host(5), 0), Outcome::Invalid);
    }
    assert_eq!(send(&mut auth, &good, &host(5), 0), Outcome::Passed);
    // A host that has never failed is read as ever.
    assert_eq!(send(&mut auth, &good, &host(6), 0), Outcome::Passed);
    // And nothing about the four was forgotten to make room.
    assert_eq!(auth.sources(), 4);
    for i in 1..=4 {
        assert_eq!(
            send(&mut auth, &good, &host(i), 0),
            Outcome::TurnedAway(1_000)
        );
    }

    // A second later the four have their failure back, so one of them can
    // give up its place, and the fifth host is counted from here on.
    assert_eq!(send(&mut auth, &forged, &host(5), SECOND), Outcome::Invalid);
    assert_eq!(
        send(&mut auth, &forged, &host(5), SECOND),
        Outcome::TurnedAway(1_000)
    );
    assert_eq!(auth.sources(), 4);
    // Whichever host gave up its place lost nothing by it: each of the four
    // has exactly the one failure it would have had.
    for i in 1..=4 {
        assert_eq!(send(&mut auth, &forged, &host(i), SECOND), Outcome::Invalid);
    }
    assert_eq!(auth.sources(), 4);
}

#[test]
fn hosts_that_fail_in_turn_cannot_make_the_table_forget_one_of_them() {
    // Five hosts and four places. However they take turns, none of them
    // gets more failures read than the limit gives it: one at once, and one
    // a second.
    let mut auth = TokenAuth::new(keys())
        .failure_limit(Some(FailureLimit::new(1, 1)))
        .max_sources(4);
    let forged = forged();
    let mut read = [0u32; 5];
    // Ten seconds, each host sending every millisecond.
    for millis in 0..10_000u64 {
        for (i, read) in read.iter_mut().enumerate() {
            let peer = format!("198.51.100.{i}:4000");
            if send(&mut auth, &forged, &peer, millis * MILLI) == Outcome::Invalid {
                *read += 1;
            }
        }
        assert!(auth.sources() <= 4);
    }
    // Four of them are held to the limit: one at once and one a second for
    // ten seconds. The fifth, for which there was no place, is read every
    // time until a place comes free.
    read.sort_unstable();
    assert_eq!(read[..4], [10, 10, 10, 10], "{read:?}");
    assert!(read[4] >= 10, "{read:?}");
}

#[test]
fn the_settings_come_with_defaults_and_are_brought_into_range() {
    assert_eq!(DEFAULT_FAILURE_LIMIT, FailureLimit::new(10, 100));
    assert_eq!(DEFAULT_MAX_SOURCES, 16_384);
    assert_eq!(MAX_SOURCES, 1 << 20);
    let auth = TokenAuth::new(keys());
    assert_eq!(auth.source_limit(), DEFAULT_MAX_SOURCES);
    assert_eq!(auth.sources(), 0);
    assert_eq!(auth.max_sources(0).source_limit(), 1);
    let auth = TokenAuth::new(keys()).max_sources(usize::MAX);
    assert_eq!(auth.source_limit(), MAX_SOURCES);
    // Setting the limit leaves the size of the table as it was.
    let auth = TokenAuth::new(keys()).max_sources(7).failure_limit(None);
    assert_eq!(auth.source_limit(), 7);
    let mut auth = auth.failure_limit(Some(FailureLimit::new(1, 1)));
    assert_eq!(auth.source_limit(), 7);
    assert_eq!(spend(&mut auth, HOST, 0), 1);
}

#[test]
fn changing_a_setting_forgets_the_counts() {
    let mut auth = TokenAuth::new(keys());
    spend(&mut auth, HOST, 0);
    assert_eq!(auth.sources(), 1);
    let mut auth = auth.max_sources(8);
    assert_eq!(auth.sources(), 0);
    assert_eq!(send(&mut auth, &good(), HOST, 0), Outcome::Passed);

    spend(&mut auth, HOST, 0);
    let mut auth = auth.failure_limit(Some(DEFAULT_FAILURE_LIMIT));
    assert_eq!(auth.sources(), 0);
    assert_eq!(send(&mut auth, &good(), HOST, 0), Outcome::Passed);
}

#[test]
fn a_clone_starts_with_the_counts_made_so_far_and_counts_on_its_own() {
    let mut first = TokenAuth::new(keys());
    let forged = forged();
    for _ in 0..99 {
        assert_eq!(send(&mut first, &forged, HOST, 0), Outcome::Invalid);
    }
    let mut second = first.clone();
    assert_eq!(send(&mut second, &forged, HOST, 0), Outcome::Invalid);
    assert_eq!(
        send(&mut second, &forged, HOST, 0),
        Outcome::TurnedAway(100)
    );
    // The first did not see the failure its clone counted.
    assert_eq!(send(&mut first, &forged, HOST, 0), Outcome::Invalid);
    assert_eq!(send(&mut first, &forged, HOST, 0), Outcome::TurnedAway(100));
    // A clone has room for as many hosts as the check it was made from.
    for i in 0..50 {
        let peer = format!("198.51.100.{i}:4000");
        assert_eq!(send(&mut second, &forged, &peer, 0), Outcome::Invalid);
    }
    assert_eq!(second.sources(), 51);
    assert_eq!(first.sources(), 1);
    assert_eq!(second.source_limit(), first.source_limit());
}

#[test]
fn a_clock_that_goes_backwards_lets_nobody_in_early() {
    let mut auth = TokenAuth::new(keys()).failure_limit(Some(FailureLimit::new(10, 1)));
    let good = good();
    assert_eq!(spend(&mut auth, HOST, 10 * SECOND), 1);
    for now in [10 * SECOND, SECOND, 0] {
        assert_eq!(send(&mut auth, &good, HOST, now), Outcome::TurnedAway(100));
    }
    assert_eq!(
        send(&mut auth, &good, HOST, 10 * SECOND + 100 * MILLI),
        Outcome::Passed
    );
}

#[test]
fn the_refusal_comes_out_of_the_authenticate_slot_as_rate_limited() {
    let mut conn = ConnInfo::memory(1);
    conn.peer = HOST.parse().unwrap();
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: WALL,
    };
    let auth = TokenAuth::new(keys()).failure_limit(Some(FailureLimit::new(1, 1)));
    let mut checks = Checks::new().with(Slot::Authenticate, Box::new(auth));
    let mut message = Message::query(1, "q", "key", "").with_credential(forged());
    assert_eq!(
        checks.run(&mut message, &ctx),
        Verdict::Refuse(Refusal::new(
            RefusalCode::Unauthorized,
            "invalid credential"
        ))
    );
    let mut want = Refusal::new(RefusalCode::RateLimited, "too many failed credentials");
    want.retry_after_ms = 1_000;
    let mut message = Message::query(2, "q", "key", "").with_credential(good());
    assert_eq!(checks.run(&mut message, &ctx), Verdict::Refuse(want));
    assert!(message.principal.is_empty());
}
