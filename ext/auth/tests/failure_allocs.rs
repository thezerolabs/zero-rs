//! Counting a failed credential and turning a host away allocate nothing of
//! their own. The allocator counts this test's own thread alone: the test
//! harness's thread may allocate while the test runs, once it has started
//! it. The counter is still one for the whole process, so this binary holds
//! this one test only.

use std::hint::black_box;
use std::net::SocketAddr;

use zero_rs_auth::{Claims, FailureLimit, Keys, TokenAuth, issue};
use zr_base::alloc::Counting;
use zr_core::{Nanos, Refusal, RefusalCode, Timestamp};
use zr_gateway::{Check, CheckCtx, ConnInfo, Message, Verdict};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

const SECOND: Nanos = 1_000_000_000;

/// A connection from the `i`th of a run of addresses.
fn conn(i: usize) -> ConnInfo {
    let mut conn = ConnInfo::memory(1);
    conn.peer = SocketAddr::from(([198, 51, (i >> 8) as u8, i as u8], 4000));
    conn
}

/// Has `auth` check `message` as it came over `conn` at `now`, and returns
/// the code it was refused with.
fn refused(
    auth: &mut TokenAuth,
    message: &mut Message,
    conn: &ConnInfo,
    now: Nanos,
) -> RefusalCode {
    let ctx = CheckCtx {
        conn,
        now,
        wall: Timestamp(1_000_000),
    };
    match auth.check(message, &ctx) {
        Verdict::Refuse(refusal) => refusal.code,
        Verdict::Pass => panic!("a forged token passed"),
    }
}

#[test]
fn counting_a_failure_and_turning_a_host_away_allocate_nothing_of_their_own() {
    const HOSTS: usize = 1_000;
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let claims = Claims::new("alice", Timestamp(2_000_000)).unwrap();
    let forged = issue(&Keys::new(1, &[0x22; 32]).unwrap(), &claims);
    let mut message = Message::query(1, "q", "key", "").with_credential(forged);
    let conns: Vec<ConnInfo> = (0..HOSTS).map(conn).collect();
    let elsewhere = conn(HOSTS);

    // What refusing a forged token allocates when nothing is counted.
    let mut auth = TokenAuth::new(keys.clone()).failure_limit(None);
    refused(&mut auth, &mut message, &elsewhere, 0);
    ALLOCATOR.start_here();
    for conn in &conns {
        let code = refused(&mut auth, &mut message, conn, 0);
        assert_eq!(code, RefusalCode::Unauthorized);
    }
    let uncounted = ALLOCATOR.stop();

    // The same, with each failure counted against a host seen for the first
    // time. The table was made when the first credential failed.
    let mut auth = TokenAuth::new(keys.clone());
    refused(&mut auth, &mut message, &elsewhere, 0);
    ALLOCATOR.start_here();
    for conn in &conns {
        let code = refused(&mut auth, &mut message, conn, 0);
        assert_eq!(code, RefusalCode::Unauthorized);
    }
    let counted = ALLOCATOR.stop();
    assert_eq!(auth.sources(), HOSTS + 1);
    assert_eq!(
        counted, uncounted,
        "counting {HOSTS} failed credentials, each from a new host, allocated"
    );

    // The same in a full table: first with no place to be had, then with
    // hosts taking the places of others.
    let mut small = TokenAuth::new(keys)
        .failure_limit(Some(FailureLimit::new(1, 1)))
        .max_sources(8);
    for i in 0..8 {
        refused(&mut small, &mut message, &conn(HOSTS + i), 0);
    }
    assert_eq!(small.sources(), 8);
    ALLOCATOR.start_here();
    for (i, conn) in conns.iter().enumerate() {
        let now = if i < HOSTS / 2 {
            0
        } else {
            i as Nanos * SECOND
        };
        let code = refused(&mut small, &mut message, conn, now);
        assert_eq!(code, RefusalCode::Unauthorized);
    }
    let in_a_full_table = ALLOCATOR.stop();
    assert_eq!(small.sources(), 8);
    assert_eq!(
        in_a_full_table, uncounted,
        "counting {HOSTS} failed credentials in a full table allocated"
    );

    // Turning a host away allocates what the refusal itself does: the text
    // it carries.
    while refused(&mut auth, &mut message, &elsewhere, 0) == RefusalCode::Unauthorized {}
    ALLOCATOR.start_here();
    for _ in 0..HOSTS {
        let code = refused(&mut auth, &mut message, &elsewhere, 0);
        assert_eq!(code, RefusalCode::RateLimited);
    }
    let turned_away = ALLOCATOR.stop();
    ALLOCATOR.start_here();
    for _ in 0..HOSTS {
        let refusal = Refusal::new(RefusalCode::RateLimited, "too many failed credentials");
        black_box(refusal);
    }
    let refusals_alone = ALLOCATOR.stop();
    assert_eq!(
        turned_away, refusals_alone,
        "turning a host away {HOSTS} times allocated more than its refusals"
    );
}
