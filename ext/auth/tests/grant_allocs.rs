//! Asking a token check what it granted, alone or through the checks of an
//! edge core, allocates nothing. The allocator counts this test's own thread
//! alone: the test harness's thread may allocate while the test runs, once it
//! has started it. The counter is still one for the whole process, so this
//! binary holds this one test only.

use zero_rs_auth::token::TokenId;
use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
use zr_base::alloc::Counting;
use zr_core::Timestamp;
use zr_gateway::{CheckCtx, Checks, ConnInfo, Grant, Message, Slot, Verdict};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

const HOUR: u64 = 3_600_000_000_000;
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);
const ROUNDS: u64 = 1_000;

#[test]
fn asking_for_a_grant_allocates_nothing() {
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let expires = Timestamp(NOW.0 + HOUR);
    let token = issue(
        &keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_id(TokenId::new([0xAB; 16]))
            .with_issued_at(NOW),
    );
    let mut checks = Checks::new().with(Slot::Authenticate, Box::new(TokenAuth::new(keys)));
    let conn = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &conn,
        now: 0,
        wall: NOW,
    };
    let mut message = Message::subscribe(1, "key").with_credential(token);
    assert_eq!(checks.run(&mut message, &ctx), Verdict::Pass);
    let want = Some(Grant::new(expires, Some([0xAB; 16])).with_key(1));
    assert_eq!(checks.grant(), want);

    let mut granted = 0u64;
    ALLOCATOR.start_here();
    for _ in 0..ROUNDS {
        granted += u64::from(std::hint::black_box(checks.grant()) == want);
    }
    let n = ALLOCATOR.stop();
    println!("allocations for {ROUNDS} grants: {n}");
    assert_eq!(granted, ROUNDS);
    assert_eq!(n, 0);
}
