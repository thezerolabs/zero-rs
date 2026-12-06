//! The freshness gate and the retired keys add no allocation to a token
//! check that passes: the same token, checked as often, costs a check with
//! both as many allocations as one with neither (the principal it gives
//! the message). The allocator counts this test's own thread alone, and the
//! counter is one for the whole process, so this binary holds this one test
//! only.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
use zr_base::alloc::Counting;
use zr_core::Timestamp;
use zr_gateway::{CheckCtx, Checks, ConnInfo, Freshness, Hold, Message, RetireKey, Slot, Verdict};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

const HOUR: u64 = 3_600_000_000_000;
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);
const ROUNDS: u64 = 1_000;

/// The allocations of `ROUNDS` checks of `token` by `checks`.
fn count(checks: &mut Checks, token: &str) -> u64 {
    let conn = ConnInfo::memory(1);
    let mut messages: Vec<Message> = (0..ROUNDS)
        .map(|_| Message::query(1, "q", "k", "").with_credential(token.to_string()))
        .collect();
    let mut passed = 0u64;
    ALLOCATOR.start_here();
    for (i, message) in messages.iter_mut().enumerate() {
        let ctx = CheckCtx {
            conn: &conn,
            now: i as u64,
            wall: NOW,
        };
        passed += u64::from(checks.run(message, &ctx) == Verdict::Pass);
    }
    let n = ALLOCATOR.stop();
    assert_eq!(passed, ROUNDS);
    n
}

#[test]
fn the_gate_and_the_retired_keys_allocate_nothing() {
    let mut keys = Keys::new(1, &[0x11; 32]).unwrap();
    keys.add(2, &[0x22; 32]).unwrap();
    let token = issue(
        &keys,
        &Claims::new("alice", Timestamp(NOW.0 + HOUR))
            .unwrap()
            .with_id(TokenId::new([0xAB; 16]))
            .with_issued_at(NOW),
    );
    let mut plain = Checks::new().with(Slot::Authenticate, Box::new(TokenAuth::new(keys.clone())));
    let mut gated = Checks::new().with(Slot::Authenticate, Box::new(TokenAuth::new(keys)));
    let fresh = Freshness::new(Arc::new(AtomicU64::new(u64::MAX)), 0, 100);
    assert_eq!(gated.change(&fresh, NOW).applied, 1);
    assert_eq!(gated.change(&RetireKey::new(2), NOW).applied, 1);
    assert_eq!(
        gated
            .change(&Hold::new([0xCD; 16], Timestamp(NOW.0 + HOUR)), NOW)
            .applied,
        1
    );
    // Warmed up, then counted.
    count(&mut plain, &token);
    count(&mut gated, &token);
    let without = count(&mut plain, &token);
    let with = count(&mut gated, &token);
    println!("allocations for {ROUNDS} checks: {without} without the gate, {with} with it");
    assert_eq!(with, without);
}
