//! The new claims cost a token check no allocation: a token with every one
//! of them, checked against a listener's name and a set of revoked ids,
//! allocates as often as a token of zero-rs 0.2 does, which is once for the
//! principal and once for the tenant. The allocator counts this test's own
//! thread alone: the test harness's thread may allocate while the test runs,
//! once it has started it. The counter is still one for the whole process, so
//! this binary holds this one test only.

use std::net::SocketAddr;
use std::time::Duration;

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
use zr_base::alloc::Counting;
use zr_core::{RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, ConnInfo, Message, Verdict};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

const HOUR: u64 = 3_600_000_000_000;
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);
const ROUNDS: u64 = 1_000;

/// The allocations of `ROUNDS` checks of `token` by `auth`, each of which
/// must end as `want` says.
fn allocations(
    auth: &mut TokenAuth,
    token: &str,
    local: SocketAddr,
    want: Option<RefusalCode>,
) -> u64 {
    let mut conn = ConnInfo::memory(1);
    conn.local = local;
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    let mut messages: Vec<Message> = (0..ROUNDS)
        .map(|_| Message::query(1, "q", "key", "").with_credential(token.to_string()))
        .collect();
    ALLOCATOR.start_here();
    for message in &mut messages {
        let verdict = auth.check(message, &ctx);
        match (verdict, want) {
            (Verdict::Pass, None) => {}
            (Verdict::Refuse(refusal), Some(code)) if refusal.code == code => {}
            (verdict, _) => panic!("{verdict:?}, not {want:?}"),
        }
    }
    let n = ALLOCATOR.stop();
    drop(messages);
    n
}

#[test]
fn the_new_claims_add_no_allocation_to_a_check() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let listener: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let expires = Timestamp(NOW.0 + HOUR);

    // A token of 0.2's form, taken because old tokens are.
    let old = issue(
        &keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_tenant("acme")
            .unwrap(),
    );
    let mut lenient = TokenAuth::new(keys.clone()).require_claims(false);
    let old_cost = allocations(&mut lenient, &old, listener, None);

    // A token with every new claim, against a listener with a name, a cap,
    // a leeway and a thousand revoked ids that are not its own.
    let new = issue(
        &keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_tenant("acme")
            .unwrap()
            .with_id(TokenId::new([0xAB; 16]))
            .with_issued_at(NOW)
            .with_audience("orders")
            .unwrap(),
    );
    // Refusals are not counted against the host, so that every one of
    // them below is told as itself.
    let mut strict = TokenAuth::new(keys.clone())
        .audience(listener, "orders")
        .unwrap()
        .max_lifetime(Some(Duration::from_secs(7_200)))
        .leeway(Duration::from_secs(30))
        .unwrap()
        .failure_limit(None);
    for i in 0..1_000u64 {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&i.to_be_bytes());
        strict.revoke(TokenId::new(id), expires, NOW).unwrap();
    }
    let new_cost = allocations(&mut strict, &new, listener, None);
    println!("allocations per check: 0.2 token {old_cost}/{ROUNDS}, new token {new_cost}/{ROUNDS}");
    assert_eq!(new_cost, old_cost);
    assert_eq!(old_cost, 2 * ROUNDS, "a principal and a tenant each time");

    // Refusing a revoked token costs what refusing an expired one does:
    // the refusal's text.
    strict
        .revoke(TokenId::new([0xAB; 16]), expires, NOW)
        .unwrap();
    let revoked_cost = allocations(&mut strict, &new, listener, Some(RefusalCode::Unauthorized));
    let expired = issue(
        &keys,
        &Claims::new("alice", NOW)
            .unwrap()
            .with_id(TokenId::new([0xCD; 16]))
            .with_issued_at(Timestamp(NOW.0 - HOUR)),
    );
    let mut plain = TokenAuth::new(keys).failure_limit(None);
    let expired_cost = allocations(
        &mut plain,
        &expired,
        listener,
        Some(RefusalCode::Unauthorized),
    );
    println!(
        "allocations per refusal: revoked {revoked_cost}/{ROUNDS}, expired {expired_cost}/{ROUNDS}"
    );
    assert_eq!(revoked_cost, expired_cost);
}
