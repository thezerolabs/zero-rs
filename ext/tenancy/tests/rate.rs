//! The rate-limit check as the gateway runs it, over time the tests inject.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use zero_rs_tenancy::rate::{DEFAULT_MAX_BUCKETS, MAX_BUCKETS};
use zero_rs_tenancy::{Limit, RateLimit, Scope, TenantCheck};
use zr_base::Rng;
use zr_core::{Nanos, Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Kind, Message, Slot, Verdict};

const SECOND: Nanos = 1_000_000_000;
const MILLI: Nanos = 1_000_000;

/// A query from `principal` of `tenant`.
fn message(tenant: &[u8], principal: &[u8]) -> Message {
    let mut message = Message::query(1, "q", "k", "");
    message.tenant = tenant.to_vec().into();
    message.principal = principal.to_vec().into();
    message
}

/// Runs `check` on `message` at monotonic time `now`.
fn run(check: &mut RateLimit, message: &mut Message, now: Nanos) -> Verdict {
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now,
        wall: Timestamp(0),
    };
    check.check(message, &ctx)
}

/// One message from `tenant` at `now`.
fn send(check: &mut RateLimit, tenant: &str, now: Nanos) -> Verdict {
    run(check, &mut message(tenant.as_bytes(), b"someone"), now)
}

/// One message from `principal` of `tenant` at `now`.
fn send_as(check: &mut RateLimit, tenant: &str, principal: &str, now: Nanos) -> Verdict {
    run(
        check,
        &mut message(tenant.as_bytes(), principal.as_bytes()),
        now,
    )
}

/// One message from `principal` of `tenant`, sent from `peer`, at `now`.
fn send_from(
    check: &mut RateLimit,
    tenant: &str,
    principal: &str,
    peer: &str,
    now: Nanos,
) -> Verdict {
    let mut conn = ConnInfo::memory(1);
    conn.peer = peer.parse().unwrap();
    let ctx = CheckCtx {
        conn: &conn,
        now,
        wall: Timestamp(0),
    };
    let mut message = message(tenant.as_bytes(), principal.as_bytes());
    check.check(&mut message, &ctx)
}

fn passes(verdict: Verdict) -> bool {
    verdict == Verdict::Pass
}

/// The retry hint of a rate-limit refusal.
fn hint(verdict: Verdict) -> u32 {
    match verdict {
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal.code, RefusalCode::RateLimited);
            assert_eq!(refusal.detail, "rate limit exceeded");
            refusal.retry_after_ms
        }
        Verdict::Pass => panic!("the message passed"),
    }
}

/// Sends from `tenant` at `now` until refused; returns how many passed.
fn drain(check: &mut RateLimit, tenant: &str, now: Nanos) -> u64 {
    let mut passed = 0;
    while passes(send(check, tenant, now)) {
        passed += 1;
    }
    passed
}

#[test]
fn a_burst_passes_and_then_the_limit_bites() {
    let mut check = RateLimit::new(Limit::new(10, 5));
    for _ in 0..5 {
        assert!(passes(send(&mut check, "acme", 0)));
    }
    let verdict = send(&mut check, "acme", 0);
    let mut expected = Refusal::new(RefusalCode::RateLimited, "rate limit exceeded");
    expected.retry_after_ms = 100;
    assert_eq!(verdict, Verdict::Refuse(expected));
}

#[test]
fn tokens_come_back_at_the_rate() {
    let mut check = RateLimit::new(Limit::new(10, 5));
    assert_eq!(drain(&mut check, "acme", 0), 5);
    // Ten a second is one every 100 ms.
    assert_eq!(hint(send(&mut check, "acme", 99 * MILLI)), 1);
    assert!(passes(send(&mut check, "acme", 100 * MILLI)));
    assert_eq!(hint(send(&mut check, "acme", 100 * MILLI)), 100);
    assert_eq!(hint(send(&mut check, "acme", 130 * MILLI)), 70);
    // Three more have arrived by 400 ms; one was used at 100 ms.
    assert_eq!(drain(&mut check, "acme", 400 * MILLI), 3);
    // Over a whole second the sustained rate is ten.
    let mut passed = 0;
    for step in 1..=1_000 {
        if passes(send(&mut check, "acme", 400 * MILLI + step * MILLI)) {
            passed += 1;
        }
    }
    assert_eq!(passed, 10);
}

#[test]
fn a_quiet_spell_refills_no_further_than_the_burst() {
    let mut check = RateLimit::new(Limit::new(10, 5));
    assert_eq!(drain(&mut check, "acme", 0), 5);
    assert_eq!(drain(&mut check, "acme", 3_600 * SECOND), 5);
    assert_eq!(drain(&mut check, "acme", 3_600 * SECOND + 250 * MILLI), 2);
}

#[test]
fn the_hint_says_when_one_token_will_be_there() {
    // An empty bucket at three a second: a third of a second, rounded up.
    let mut check = RateLimit::new(Limit::new(3, 1));
    assert!(passes(send(&mut check, "acme", 0)));
    assert_eq!(hint(send(&mut check, "acme", 0)), 334);
    assert_eq!(hint(send(&mut check, "acme", 300 * MILLI)), 34);
    assert_eq!(hint(send(&mut check, "acme", 333 * MILLI)), 1);
    assert!(passes(send(&mut check, "acme", 334 * MILLI)));

    // One a second.
    let mut check = RateLimit::new(Limit::new(1, 1));
    assert!(passes(send(&mut check, "acme", 0)));
    assert_eq!(hint(send(&mut check, "acme", 0)), 1_000);
    assert_eq!(hint(send(&mut check, "acme", 1)), 1_000);
    assert_eq!(hint(send(&mut check, "acme", 400 * MILLI)), 600);
}

#[test]
fn waiting_for_the_hint_is_enough_and_a_millisecond_less_is_not() {
    let mut rng = Rng::new(0x4A7E_0001);
    for _ in 0..2_000 {
        let limit = Limit::new(rng.range(1, 5_000) as u32, rng.range(1, 20) as u32);
        let mut check = RateLimit::new(limit);
        let start = rng.below(1 << 40);
        assert_eq!(drain(&mut check, "acme", start), limit.burst as u64);
        let now = start + rng.below(SECOND / limit.per_second as u64);
        let verdict = send(&mut check, "acme", now);
        if passes(verdict.clone()) {
            continue;
        }
        let wait = hint(verdict) as u64;
        assert!((1..=1_000).contains(&wait), "{limit:?}: hint {wait}");

        let mut early = check.clone();
        if wait > 1 {
            assert!(
                !passes(send(&mut early, "acme", now + (wait - 1) * MILLI)),
                "{limit:?}: passed a millisecond before the hint {wait}"
            );
        }
        assert!(
            passes(send(&mut check, "acme", now + wait * MILLI)),
            "{limit:?}: refused after waiting for the hint {wait}"
        );
    }
}

#[test]
fn a_refused_message_takes_nothing() {
    let mut check = RateLimit::new(Limit::new(1, 1));
    assert!(passes(send(&mut check, "acme", 0)));
    for _ in 0..10_000 {
        assert_eq!(hint(send(&mut check, "acme", 500 * MILLI)), 500);
    }
    assert!(passes(send(&mut check, "acme", SECOND)));
}

#[test]
fn very_long_gaps_do_not_overflow() {
    for limit in [
        Limit::new(1, 1),
        Limit::new(10, 5),
        Limit::new(u32::MAX, 3),
        Limit::new(1, u32::MAX),
        Limit::new(u32::MAX, u32::MAX),
    ] {
        let mut check = RateLimit::new(limit);
        assert!(passes(send(&mut check, "acme", 0)), "{limit:?}");
        assert!(passes(send(&mut check, "acme", u64::MAX)), "{limit:?}");
        assert!(passes(send(&mut check, "other", u64::MAX)), "{limit:?}");
    }

    // After the longest gap there is exactly a burst, no more.
    let mut check = RateLimit::new(Limit::new(u32::MAX, 3));
    assert_eq!(drain(&mut check, "acme", 0), 3);
    assert_eq!(drain(&mut check, "acme", u64::MAX), 3);
    assert_eq!(hint(send(&mut check, "acme", u64::MAX)), 1);

    let mut check = RateLimit::new(Limit::new(1, 3));
    assert_eq!(drain(&mut check, "acme", 5), 3);
    assert_eq!(drain(&mut check, "acme", u64::MAX), 3);
    assert_eq!(hint(send(&mut check, "acme", u64::MAX)), 1_000);
}

#[test]
fn time_that_goes_backwards_adds_nothing_and_breaks_nothing() {
    let mut check = RateLimit::new(Limit::new(10, 1));
    assert!(passes(send(&mut check, "acme", 10 * SECOND)));
    assert_eq!(hint(send(&mut check, "acme", 9 * SECOND)), 100);
    assert_eq!(hint(send(&mut check, "acme", 0)), 100);
    // Time counts on from the latest moment the bucket saw.
    assert_eq!(hint(send(&mut check, "acme", 10 * SECOND + 40 * MILLI)), 60);
    assert!(passes(send(&mut check, "acme", 10 * SECOND + 100 * MILLI)));
}

#[test]
fn a_zero_rate_never_refills_and_gives_no_hint() {
    let mut check = RateLimit::new(Limit::new(0, 2));
    assert_eq!(drain(&mut check, "acme", 0), 2);
    assert_eq!(hint(send(&mut check, "acme", 0)), 0);
    assert_eq!(hint(send(&mut check, "acme", u64::MAX)), 0);
}

#[test]
fn a_zero_burst_never_passes_and_gives_no_hint() {
    let mut check = RateLimit::new(Limit::new(1_000, 0));
    assert_eq!(hint(send(&mut check, "acme", 0)), 0);
    assert_eq!(hint(send(&mut check, "acme", 3_600 * SECOND)), 0);
}

#[test]
fn each_tenant_has_its_own_bucket() {
    let mut check = RateLimit::new(Limit::new(1, 2));
    assert_eq!(drain(&mut check, "acme", 0), 2);
    assert_eq!(drain(&mut check, "globex", 0), 2);
    assert_eq!(drain(&mut check, "acme", 0), 0);
    assert_eq!(check.buckets(), 2);
}

#[test]
fn by_default_a_tenant_shares_one_bucket_among_its_principals() {
    let mut check = RateLimit::new(Limit::new(1, 2));
    assert!(passes(send_as(&mut check, "acme", "alice", 0)));
    assert!(passes(send_as(&mut check, "acme", "bob", 0)));
    assert!(!passes(send_as(&mut check, "acme", "carol", 0)));
    assert!(!passes(send_as(&mut check, "acme", "alice", 0)));
    assert_eq!(check.buckets(), 1);
}

#[test]
fn per_principal_buckets() {
    let mut check = RateLimit::new(Limit::new(1, 2)).scope(Scope::Principal);
    for (tenant, principal) in [
        ("acme", "alice"),
        ("acme", "bob"),
        // The same principal name under another tenant is someone else.
        ("globex", "alice"),
        // Names that run together the same way are still different pairs.
        ("ab", "c"),
        ("a", "bc"),
        ("", "abc"),
        ("abc", ""),
        ("", ""),
    ] {
        assert!(passes(send_as(&mut check, tenant, principal, 0)));
        assert!(passes(send_as(&mut check, tenant, principal, 0)));
        assert_eq!(
            hint(send_as(&mut check, tenant, principal, 0)),
            1_000,
            "{tenant:?} {principal:?}"
        );
    }
    assert_eq!(check.buckets(), 8);
}

#[test]
fn senders_without_a_principal_are_counted_by_address() {
    let mut check = RateLimit::new(Limit::new(1, 1)).scope(Scope::Principal);
    // One client with no principal uses up its bucket, from any port...
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.1:1000",
        0
    )));
    let refused = send_from(&mut check, "acme", "", "192.0.2.1:2000", 0);
    assert_eq!(hint(refused), 1_000);
    // ...and another client is not held back by it.
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.2:1000",
        0
    )));
    // An IPv4 client seen through an IPv6 socket is the same client.
    let refused = send_from(&mut check, "acme", "", "[::ffff:192.0.2.1]:1000", 0);
    assert_eq!(hint(refused), 1_000);
    // The addresses of one IPv6 /64 are one client.
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "[2001:db8:0:1::1]:1000",
        0
    )));
    let refused = send_from(&mut check, "acme", "", "[2001:db8:0:1:ff::2]:1000", 0);
    assert_eq!(hint(refused), 1_000);
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "[2001:db8:0:2::1]:1000",
        0
    )));
    // The same address under another tenant, or with a principal, is
    // counted apart.
    assert!(passes(send_from(
        &mut check,
        "globex",
        "",
        "192.0.2.1:1000",
        0
    )));
    assert!(passes(send_from(
        &mut check,
        "acme",
        "alice",
        "192.0.2.1:1000",
        0
    )));
    // A principal has one bucket, from whatever address it sends.
    let refused = send_from(&mut check, "acme", "alice", "192.0.2.9:1000", 0);
    assert_eq!(hint(refused), 1_000);
    assert_eq!(check.buckets(), 6);

    // In the tenant scope the bucket is the tenant's, whoever sends.
    let mut check = RateLimit::new(Limit::new(1, 1));
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.1:1000",
        0
    )));
    assert!(!passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.2:1000",
        0
    )));
    assert!(!passes(send_from(
        &mut check,
        "acme",
        "bob",
        "192.0.2.3:1000",
        0
    )));
    assert_eq!(check.buckets(), 1);
}

#[test]
fn senders_without_a_principal_never_take_the_places_of_principals() {
    let mut check = RateLimit::new(Limit::new(1, 1))
        .scope(Scope::Principal)
        .max_buckets(2);
    // Two hosts without a principal fill the buckets kept for them, so a
    // third is turned away for now...
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.1:1000",
        0
    )));
    assert!(passes(send_from(
        &mut check,
        "acme",
        "",
        "192.0.2.2:1000",
        0
    )));
    let refused = send_from(&mut check, "acme", "", "192.0.2.3:1000", 0);
    assert_eq!(hint(refused), 1_000);
    // ...but principals still find places of their own.
    assert!(passes(send_from(
        &mut check,
        "acme",
        "alice",
        "192.0.2.1:1000",
        0
    )));
    assert!(passes(send_from(
        &mut check,
        "acme",
        "bob",
        "192.0.2.3:1000",
        0
    )));
    assert_eq!(check.buckets(), 4);
    assert_eq!(check.bucket_limit(), 2);
}

#[test]
fn messages_without_a_tenant_share_one_bucket() {
    let mut check = RateLimit::new(Limit::new(1, 2));
    assert!(passes(send_as(&mut check, "", "alice", 0)));
    assert!(passes(send_as(&mut check, "", "", 0)));
    assert!(!passes(send_as(&mut check, "", "bob", 0)));
    assert_eq!(check.buckets(), 1);
}

#[test]
fn a_tenant_can_have_a_limit_of_its_own() {
    let mut check = RateLimit::new(Limit::new(1, 2))
        .with_override("big", Limit::new(100, 50))
        .unwrap()
        .with_override("blocked", Limit::new(0, 0))
        .unwrap();
    assert_eq!(check.limit_for(b"big"), Limit::new(100, 50));
    assert_eq!(check.limit_for(b"blocked"), Limit::new(0, 0));
    assert_eq!(check.limit_for(b"anyone-else"), Limit::new(1, 2));

    assert_eq!(drain(&mut check, "big", 0), 50);
    assert_eq!(hint(send(&mut check, "big", 0)), 10);
    assert_eq!(drain(&mut check, "small", 0), 2);
    assert_eq!(hint(send(&mut check, "small", 0)), 1_000);
    assert_eq!(drain(&mut check, "blocked", 0), 0);
    assert_eq!(hint(send(&mut check, "blocked", 0)), 0);

    // A later override for the same tenant replaces the earlier one.
    let mut check = check.with_override("big", Limit::new(1, 1)).unwrap();
    assert_eq!(drain(&mut check, "big", 0), 1);
}

#[test]
fn in_the_principal_scope_an_override_applies_to_each_principal_of_the_tenant() {
    let mut check = RateLimit::new(Limit::new(1, 1))
        .scope(Scope::Principal)
        .with_override("big", Limit::new(10, 3))
        .unwrap();
    for principal in ["alice", "bob"] {
        for _ in 0..3 {
            assert!(passes(send_as(&mut check, "big", principal, 0)));
        }
        assert_eq!(hint(send_as(&mut check, "big", principal, 0)), 100);
    }
    assert!(passes(send_as(&mut check, "small", "alice", 0)));
    assert_eq!(hint(send_as(&mut check, "small", "alice", 0)), 1_000);
}

#[test]
fn the_bucket_table_is_bounded() {
    let mut check = RateLimit::new(Limit::new(1, 2)).max_buckets(3);
    assert_eq!(check.bucket_limit(), 3);
    // Three tenants use up their buckets, "a" first.
    assert_eq!(drain(&mut check, "a", 0), 2);
    assert_eq!(drain(&mut check, "b", 100 * MILLI), 2);
    assert_eq!(drain(&mut check, "c", 200 * MILLI), 2);
    assert_eq!(check.buckets(), 3);

    // A fourth arrives at one second. Every bucket still owes something, so
    // none is given up, and the fourth is turned away until "a" has filled
    // up again, at two seconds.
    assert_eq!(hint(send(&mut check, "d", SECOND)), 1_000);
    assert_eq!(check.buckets(), 3);
    // Nothing was forgotten: "b" and "c" hold what they had.
    assert_eq!(hint(send(&mut check, "b", SECOND)), 100);
    assert_eq!(hint(send(&mut check, "c", SECOND)), 200);

    // At two seconds "a" is full again, and the fourth takes its place.
    assert!(passes(send(&mut check, "d", 2 * SECOND)));
    assert_eq!(check.buckets(), 3);
    // "a" comes back. No bucket has filled up; "b" will first, at 2.1 s.
    assert_eq!(hint(send(&mut check, "a", 2 * SECOND)), 100);
    // Then "a" takes the place of "b" with a full bucket, which is what its
    // own would have held by then.
    assert_eq!(drain(&mut check, "a", 2_100 * MILLI), 2);
    assert_eq!(check.buckets(), 3);
}

#[test]
fn senders_that_take_turns_cannot_reset_their_buckets() {
    // Five senders take turns through a table of four buckets, one message
    // every microsecond for a tenth of a second. A bucket holds two tokens
    // and gains one a second, so none fills up again in that time and none
    // can be given up: the four senders that have buckets send two messages
    // each, and the fifth sends none.
    let mut check = RateLimit::new(Limit::new(1, 2))
        .scope(Scope::Principal)
        .max_buckets(4);
    let names = ["p0", "p1", "p2", "p3", "p4"];
    let mut passed = 0;
    for step in 0..100_000u64 {
        let name = names[(step % 5) as usize];
        if passes(send_as(&mut check, "acme", name, step * 1_000)) {
            passed += 1;
        }
    }
    assert_eq!(passed, 8, "{passed} messages passed");
    assert_eq!(check.buckets(), 4);
}

#[test]
fn a_flood_of_senders_never_grows_the_table_past_its_limit() {
    // Every message comes from someone new: a principal, or a quarter of
    // the time a host without one. Each kind has 64 buckets.
    let mut check = RateLimit::new(Limit::new(1, 1))
        .scope(Scope::Principal)
        .max_buckets(64);
    let mut rng = Rng::new(0x4A7E_0002);
    let mut conn = ConnInfo::memory(1);
    for now in 0..50_000u64 {
        let len = match rng.below(4) {
            0 => 0,
            _ => 1 + rng.below(255) as usize,
        };
        let mut principal = vec![0u8; len];
        rng.fill(&mut principal);
        let mut tenant = vec![0u8; rng.below(256) as usize];
        rng.fill(&mut tenant);
        let mut address = [0u8; 16];
        rng.fill(&mut address);
        conn.peer = SocketAddr::from((address, 443));
        let ctx = CheckCtx {
            conn: &conn,
            now,
            wall: Timestamp(0),
        };
        check.check(&mut message(&tenant, &principal), &ctx);
        assert!(check.buckets() <= 2 * 64);
    }
    assert_eq!(check.buckets(), 2 * 64);
}

/// One message without a principal from the host `peer` at `now`.
fn send_host(check: &mut RateLimit, peer: &str, now: Nanos) -> Verdict {
    send_from(check, "acme", "", peer, now)
}

/// The address of the `i`th of a run of hosts that send nothing else.
fn new_host(i: u64) -> String {
    format!("198.51.{}.{}:1000", i >> 8, i & 255)
}

#[test]
fn a_flood_of_new_hosts_cannot_free_a_host_that_is_being_slowed() {
    // Four buckets for hosts without a principal, and four hosts that have
    // each spent theirs at time zero. A bucket is full again at two seconds.
    let mut check = RateLimit::new(Limit::new(1, 2))
        .scope(Scope::Principal)
        .max_buckets(4);
    let slowed = |host: u8| format!("192.0.2.{host}:1000");
    for host in 1..=4 {
        assert!(passes(send_host(&mut check, &slowed(host), 0)));
        assert!(passes(send_host(&mut check, &slowed(host), 0)));
        assert_eq!(hint(send_host(&mut check, &slowed(host), 0)), 1_000);
    }
    // 10,000 hosts that are new to the table arrive in the 0.9 seconds
    // after. No bucket has filled up, so none is given up: each new host is
    // told how long it is until one will have.
    for i in 0..10_000u64 {
        let now = i * 90_000;
        let refused = send_host(&mut check, &new_host(i), now);
        assert_eq!(hint(refused) as u64, (2 * SECOND - now).div_ceil(MILLI));
    }
    assert_eq!(check.buckets(), 4);
    // The four are where they would have been without the flood: nothing
    // they owe was forgotten.
    for host in 1..=4 {
        assert_eq!(hint(send_host(&mut check, &slowed(host), 900 * MILLI)), 100);
        assert!(passes(send_host(&mut check, &slowed(host), SECOND)));
        assert_eq!(hint(send_host(&mut check, &slowed(host), SECOND)), 1_000);
    }
}

#[test]
fn a_full_table_turns_a_new_host_away_only_until_a_bucket_has_filled_up_again() {
    let mut check = RateLimit::new(Limit::new(1, 2))
        .scope(Scope::Principal)
        .max_buckets(2);
    let (first, second, third) = ("192.0.2.1:1000", "192.0.2.2:1000", "192.0.2.3:1000");
    // The first host spends its bucket, which is full again at two seconds.
    // The second sends once, and its bucket is full again at one second.
    assert!(passes(send_host(&mut check, first, 0)));
    assert!(passes(send_host(&mut check, first, 0)));
    assert!(passes(send_host(&mut check, second, 0)));

    // A third host finds no place, and is told when there will be one.
    assert_eq!(hint(send_host(&mut check, third, 0)), 1_000);
    assert_eq!(hint(send_host(&mut check, third, 999 * MILLI)), 1);
    // At one second it takes the place of the second, with a full bucket.
    assert!(passes(send_host(&mut check, third, SECOND)));
    assert!(passes(send_host(&mut check, third, SECOND)));
    assert_eq!(hint(send_host(&mut check, third, SECOND)), 1_000);
    assert_eq!(check.buckets(), 2);

    // The second host comes back. A host whose bucket had filled up again
    // has no place to keep, so it waits like any new host: for the first
    // host's bucket, which is full at two seconds.
    assert_eq!(hint(send_host(&mut check, second, SECOND)), 1_000);
    // Then it has a full bucket, which is what its own would have held.
    assert!(passes(send_host(&mut check, second, 2 * SECOND)));
    assert!(passes(send_host(&mut check, second, 2 * SECOND)));
    assert_eq!(hint(send_host(&mut check, second, 2 * SECOND)), 1_000);
    // And the first host waits in its turn, for the third's bucket.
    assert_eq!(hint(send_host(&mut check, first, 2 * SECOND)), 1_000);
    assert_eq!(check.buckets(), 2);
}

#[test]
fn what_a_flood_of_hosts_is_let_send_is_bounded_by_the_table() {
    // Eight buckets of five tokens that gain ten a second. For ten seconds
    // a host that is new arrives every millisecond and tries to send a
    // whole burst. If a full table gave up its oldest bucket, each of the
    // 10,000 would be let send its five.
    const BUCKETS: u64 = 8;
    const SECONDS: u64 = 10;
    let mut check = RateLimit::new(Limit::new(10, 5))
        .scope(Scope::Principal)
        .max_buckets(BUCKETS as usize);
    let mut passed = 0;
    for i in 0..SECONDS * 1_000 {
        let peer = new_host(i);
        for _ in 0..5 {
            if passes(send_host(&mut check, &peer, i * MILLI)) {
                passed += 1;
            }
        }
        assert!(check.buckets() <= BUCKETS as usize);
    }
    // Each place is let send what one bucket is, whoever holds it: a burst,
    // and the rate from then on.
    assert!(
        passed <= BUCKETS * (5 + 10 * SECONDS),
        "{passed} messages passed"
    );
    // The table was not shut either: a host got in whenever a bucket had
    // filled up again.
    assert!(passed >= 700, "{passed} messages passed");
}

#[test]
fn the_table_size_has_a_default_and_a_range() {
    let limit = Limit::new(1, 1);
    assert_eq!(RateLimit::new(limit).bucket_limit(), DEFAULT_MAX_BUCKETS);
    assert_eq!(RateLimit::new(limit).max_buckets(0).bucket_limit(), 1);
    assert_eq!(
        RateLimit::new(limit).max_buckets(usize::MAX).bucket_limit(),
        MAX_BUCKETS
    );
    // A table of one bucket still limits whoever holds it, and keeps the
    // bucket until it has filled up again.
    let mut check = RateLimit::new(limit).max_buckets(1);
    assert!(passes(send(&mut check, "a", 0)));
    assert!(!passes(send(&mut check, "a", 0)));
    assert_eq!(hint(send(&mut check, "b", 0)), 1_000);
    assert!(passes(send(&mut check, "b", SECOND)));
    assert_eq!(hint(send(&mut check, "a", SECOND)), 1_000);
    assert_eq!(check.buckets(), 1);
}

#[test]
fn changing_a_setting_forgets_the_buckets() {
    let limit = Limit::new(1, 1);
    let mut check = RateLimit::new(limit);
    assert_eq!(drain(&mut check, "acme", 0), 1);
    assert_eq!(check.buckets(), 1);

    let mut check = check.max_buckets(10);
    assert_eq!(check.buckets(), 0);
    assert_eq!(drain(&mut check, "acme", 0), 1);

    let mut check = check.with_override("acme", Limit::new(1, 4)).unwrap();
    assert_eq!(check.buckets(), 0);
    assert_eq!(check.bucket_limit(), 10);
    assert_eq!(drain(&mut check, "acme", 0), 4);

    let mut check = check.scope(Scope::Principal);
    assert_eq!(check.buckets(), 0);
    assert_eq!(check.bucket_limit(), 10);
    assert_eq!(drain(&mut check, "acme", 0), 4);
}

#[test]
fn identities_too_long_to_count_are_refused() {
    let long = vec![b'x'; 256];
    let fits = vec![b'x'; 255];
    let forbidden = Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "identity too long"));

    let mut check = RateLimit::new(Limit::new(1, 1));
    assert_eq!(run(&mut check, &mut message(&long, b"p"), 0), forbidden);
    assert_eq!(check.buckets(), 0);
    assert!(passes(run(&mut check, &mut message(&fits, b"p"), 0)));
    // The principal is not counted in the tenant scope, so its length is
    // not looked at.
    assert!(passes(run(&mut check, &mut message(b"t", &long), 0)));

    let mut check = RateLimit::new(Limit::new(1, 1)).scope(Scope::Principal);
    assert_eq!(run(&mut check, &mut message(b"t", &long), 0), forbidden);
    assert_eq!(run(&mut check, &mut message(&long, b"p"), 0), forbidden);
    assert_eq!(check.buckets(), 0);
    assert!(passes(run(&mut check, &mut message(&fits, &fits), 0)));
    assert_eq!(check.buckets(), 1);
}

#[test]
fn every_kind_of_message_takes_one_token() {
    let mut check = RateLimit::new(Limit::new(1, 5));
    for kind in [
        Kind::Command,
        Kind::Query,
        Kind::Signal,
        Kind::Subscribe,
        Kind::Unsubscribe,
    ] {
        let mut m = Message::new(kind, 1);
        m.tenant = "acme".into();
        assert!(passes(run(&mut check, &mut m, 0)), "{kind:?}");
    }
    assert!(!passes(send(&mut check, "acme", 0)));
}

#[test]
fn the_message_is_never_changed() {
    let mut check = RateLimit::new(Limit::new(1, 1));
    for _ in 0..2 {
        let mut m = message(b"acme", b"alice").with_credential("c");
        let before = m.clone();
        run(&mut check, &mut m, 0);
        assert_eq!(m, before);
    }
}

#[test]
fn clones_count_separately() {
    let mut first = RateLimit::new(Limit::new(1, 2));
    let mut second = first.clone();
    assert_eq!(drain(&mut first, "acme", 0), 2);
    assert_eq!(drain(&mut second, "acme", 0), 2);
    assert_eq!(drain(&mut first, "acme", 0), 0);
}

#[test]
fn in_its_slot_after_the_tenant_check() {
    let mut conn = ConnInfo::memory(1);
    conn.server_name = "acme.example.com".to_string();
    let mut checks = Checks::new()
        .with(Slot::RateLimit, Box::new(RateLimit::new(Limit::new(1, 2))))
        .with(
            Slot::Tenant,
            Box::new(
                TenantCheck::new()
                    .server_name("acme.example.com", "acme")
                    .unwrap()
                    .allow_anonymous(true),
            ),
        );
    assert_eq!(checks.len(), 2);
    let at = |now: Nanos| CheckCtx {
        conn: &conn,
        now,
        wall: Timestamp(0),
    };
    for request in 0..2 {
        let mut m = Message::command(request, "n", "k", "");
        assert_eq!(checks.run(&mut m, &at(0)), Verdict::Pass);
        assert_eq!(&m.tenant[..], b"acme");
    }
    let mut m = Message::command(3, "n", "k", "");
    match checks.run(&mut m, &at(0)) {
        Verdict::Refuse(refusal) => {
            assert_eq!(refusal.code, RefusalCode::RateLimited);
            assert_eq!(refusal.retry_after_ms, 1_000);
        }
        Verdict::Pass => panic!("the third message passed"),
    }
    let mut m = Message::command(4, "n", "k", "");
    assert_eq!(checks.run(&mut m, &at(SECOND)), Verdict::Pass);
}

/// Stands in for an authentication check: whoever sends the credential
/// `good` is "ann", and any other credential is refused.
struct Password;

impl Check for Password {
    fn name(&self) -> &'static str {
        "password"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        if &message.credential[..] != b"good" {
            return Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "invalid credential",
            ));
        }
        message.principal = "ann".into();
        Verdict::Pass
    }
}

#[test]
fn a_message_that_authentication_refuses_never_reaches_the_limit() {
    // The slots run in order and stop at the first refusal, so the limit is
    // never asked about a message whose credential failed: it cannot slow
    // the sender of such messages, and they take nothing from anyone's
    // bucket. Counting failed credentials is the authentication check's own
    // work.
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: Timestamp(0),
    };
    let mut checks = Checks::new()
        .with(Slot::RateLimit, Box::new(RateLimit::new(Limit::new(1, 2))))
        .with(Slot::Authenticate, Box::new(Password));
    for request in 0..1_000 {
        let mut m = Message::query(request, "q", "k", "").with_credential("bad");
        match checks.run(&mut m, &ctx) {
            Verdict::Refuse(refusal) => assert_eq!(refusal.code, RefusalCode::Unauthorized),
            Verdict::Pass => panic!("a bad credential passed"),
        }
    }
    // The bucket still holds its whole burst.
    for request in 0..2 {
        let mut m = Message::query(request, "q", "k", "").with_credential("good");
        assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
    }
    let mut m = Message::query(2, "q", "k", "").with_credential("good");
    assert_eq!(hint(checks.run(&mut m, &ctx)), 1_000);
}

#[test]
fn the_check_has_a_name() {
    assert_eq!(RateLimit::new(Limit::new(1, 1)).name(), "rate-limit");
}

/// A second, plainer statement of what the check should do, to compare it
/// with: buckets in a map, and the order of use in a list. When the table is
/// full, a new sender may only have the place of a bucket that has filled up
/// again. The check looks at up to eight buckets for one; these tables hold
/// at most five, so the model looks at all of them.
struct Model {
    limit: Limit,
    max: usize,
    /// Level in billionths of a token, and the latest time seen.
    buckets: BTreeMap<Vec<u8>, (u128, u64)>,
    /// Keys from the most to the least recently used.
    order: Vec<Vec<u8>>,
}

impl Model {
    /// The hint for a bucket `short` billionths of a token below what it
    /// needs.
    fn wait(&self, short: u128) -> u32 {
        if self.limit.per_second == 0 || self.limit.burst == 0 {
            return 0;
        }
        let per_milli = self.limit.per_second as u128 * 1_000_000;
        short.div_ceil(per_milli).max(1) as u32
    }

    /// `None` for a pass, or the hint.
    fn send(&mut self, tenant: &[u8], now: Nanos) -> Option<u32> {
        const TOKEN: u128 = 1_000_000_000;
        let cap = self.limit.burst as u128 * TOKEN;
        if !self.buckets.contains_key(tenant) {
            if self.order.len() == self.max {
                // Oldest first; each bucket passed over goes to the front.
                let mut hint = 0;
                let mut gone = None;
                for _ in 0..self.order.len() {
                    let key = self.order.pop().unwrap();
                    let (level, seen) = self.buckets[&key];
                    let gained = now.saturating_sub(seen) as u128 * self.limit.per_second as u128;
                    let short = cap.saturating_sub(level + gained);
                    if short == 0 {
                        gone = Some(key);
                        break;
                    }
                    let wait = self.wait(short);
                    if wait > 0 && (hint == 0 || wait < hint) {
                        hint = wait;
                    }
                    self.order.insert(0, key);
                }
                match gone {
                    Some(key) => {
                        self.buckets.remove(&key);
                    }
                    None => return Some(hint),
                }
            }
            self.buckets.insert(tenant.to_vec(), (cap, now));
        }
        self.order.retain(|key| key != tenant);
        self.order.insert(0, tenant.to_vec());

        let (level, seen) = self.buckets.get_mut(tenant).unwrap();
        if now > *seen {
            let gained = (now - *seen) as u128 * self.limit.per_second as u128;
            *level = (*level + gained).min(cap);
            *seen = now;
        }
        if *level >= TOKEN {
            *level -= TOKEN;
            return None;
        }
        let short = TOKEN - *level;
        Some(self.wait(short))
    }
}

#[test]
fn the_check_agrees_with_a_plain_model_over_random_traffic() {
    let mut rng = Rng::new(0x4A7E_0003);
    for round in 0..200 {
        let limit = Limit::new(rng.below(50) as u32, rng.below(6) as u32);
        let max = rng.range(1, 6) as usize;
        let mut check = RateLimit::new(limit).max_buckets(max);
        let mut model = Model {
            limit,
            max,
            buckets: BTreeMap::new(),
            order: Vec::new(),
        };
        let mut now = rng.below(1_000);
        for step in 0..400 {
            let tenant = [b't', b'0' + rng.below(8) as u8];
            now = match rng.below(20) {
                // Now and then the clock stands still, leaps, or slips back.
                0 => now,
                1 => now.saturating_add(rng.below(1 << 50)),
                2 => now.saturating_sub(rng.below(SECOND)),
                _ => now + rng.below(300 * MILLI),
            };
            let expected = model.send(&tenant, now);
            let got = match run(&mut check, &mut message(&tenant, b""), now) {
                Verdict::Pass => None,
                Verdict::Refuse(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::RateLimited);
                    Some(refusal.retry_after_ms)
                }
            };
            assert_eq!(
                got, expected,
                "round {round} step {step}: {limit:?}, {max} buckets, at {now}"
            );
            assert_eq!(check.buckets(), model.order.len());
        }
    }
}
