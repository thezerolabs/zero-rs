//! How long a revoke kept in the log is held, and the freshness of a
//! node's copy of the revokes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_gateway::{
    ChangeRefusal, Check, CheckCtx, Checks, Freshness, Message, Revocation, Slot, Verdict,
};
use zr_core::{RefusalCode, Timestamp};

const SECOND: u64 = 1_000_000_000;

/// Whether a check with `r`'s rules, on a node whose clock reads `clock`,
/// takes a credential that expires at `exp`: while the clock is before the
/// expiry plus the leeway.
fn taken(r: &Revocation, exp: Timestamp, clock: u64) -> bool {
    clock < exp.0 + r.leeway
}

/// The end of a hold is the latest time a check could still take the
/// credential, plus the skew. A node whose clock is behind the clock that
/// stamps the log's records by exactly the skew no longer takes the
/// credential when a record stamped at the end drops the entry; an end one
/// nanosecond earlier would leave it a nanosecond in which it does.
#[test]
fn the_end_of_a_hold_covers_the_check_and_the_skew_at_the_boundary() {
    let leeway = 2 * SECOND;
    let skew = 3 * SECOND;
    let r = Revocation::new(Some(60 * SECOND), leeway);
    let now = Timestamp(1_000 * SECOND);

    // The credential's own expiry is the later: until + leeway + skew.
    let until = Timestamp(now.0 + 600 * SECOND);
    let end = r.end(until, now, skew).expect("in force");
    assert_eq!(end.0, until.0 + leeway + skew);
    let behind = end.0 - skew;
    assert!(!taken(&r, until, behind), "taken when the entry is dropped");
    assert!(
        taken(&r, until, behind - 1),
        "an end a nanosecond earlier would drop it while the node still takes it"
    );

    // The cap is the later: now + longest + 2 * leeway + skew.
    let until = Timestamp(now.0 + 10 * SECOND);
    let end = r.end(until, now, skew).expect("in force");
    assert_eq!(end.0, now.0 + 60 * SECOND + 2 * leeway + skew);
    // A credential that passed at `now` is taken at most `longest` after,
    // with the leeway on both its times.
    let latest = Timestamp(now.0 + 60 * SECOND + leeway);
    assert!(!taken(&r, latest, end.0 - skew));
    assert!(taken(&r, latest, end.0 - skew - 1));

    // With no cap the hold never ends by itself.
    let uncapped = Revocation::new(None, leeway);
    assert_eq!(uncapped.end(until, now, skew), Ok(Timestamp(u64::MAX)));
}

/// A revoke of a credential that no check takes any longer is refused, by
/// the leeway's last nanosecond.
#[test]
fn a_revoke_whose_time_has_passed_is_refused() {
    let r = Revocation::new(Some(60 * SECOND), 2 * SECOND);
    let now = Timestamp(1_000 * SECOND);
    let until = Timestamp(now.0 - 2 * SECOND);
    assert_eq!(r.end(until, now, 0), Err(ChangeRefusal::Passed));
    let until = Timestamp(until.0 + 1);
    assert!(r.end(until, now, 0).is_ok());
    // Saturating at the top of the clock.
    let far = Timestamp(u64::MAX - 1);
    assert_eq!(r.end(far, now, SECOND), Ok(Timestamp(u64::MAX)));
}

struct Capped(Option<Revocation>);

impl Check for Capped {
    fn name(&self) -> &'static str {
        "capped"
    }

    fn check(&mut self, _message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn revocation(&self) -> Option<Revocation> {
        self.0
    }
}

/// The checks together need the longer lifetime, none capped if one is
/// not, and the longer leeway.
#[test]
fn the_checks_join_what_they_need_held() {
    assert_eq!(Checks::new().revocation(), None);
    let a = Revocation::new(Some(60), 5);
    let b = Revocation::new(Some(90), 2);
    let checks = Checks::new()
        .with(Slot::Authenticate, Box::new(Capped(Some(a))))
        .with(Slot::Custom, Box::new(Capped(None)))
        .with(Slot::Custom, Box::new(Capped(Some(b))));
    assert_eq!(checks.revocation(), Some(Revocation::new(Some(90), 5)));
    let checks = checks.with(
        Slot::Custom,
        Box::new(Capped(Some(Revocation::new(None, 1)))),
    );
    assert_eq!(checks.revocation(), Some(Revocation::new(None, 5)));
}

/// A bound that stops moving turns into `Unavailable` once it has passed,
/// on the edge core's clock shifted onto the bound's.
#[test]
fn a_bound_that_stops_moving_is_not_fresh_once_it_has_passed() {
    let until = Arc::new(AtomicU64::new(1_000));
    let fresh = Freshness::new(until.clone(), 0, 250);
    assert!(fresh.fresh(999));
    assert!(!fresh.fresh(1_000));
    let refusal = fresh.refusal();
    assert_eq!(refusal.code, RefusalCode::Unavailable);
    assert_eq!(refusal.retry_after_ms, 250);

    // The edge's clock 6 behind the bound's: shifted by 6.
    let shifted = Freshness::new(until.clone(), 6, 250);
    assert!(shifted.fresh(993));
    assert!(!shifted.fresh(994));
    // 6 ahead: a shift of -6, modulo 2^64.
    let shifted = Freshness::new(until.clone(), 6u64.wrapping_neg(), 250);
    assert!(shifted.fresh(1_005));
    assert!(!shifted.fresh(1_006));

    // Moving on makes it fresh again; never gated at the top.
    until.store(5_000, Ordering::Relaxed);
    assert!(fresh.fresh(4_999));
    until.store(u64::MAX, Ordering::Relaxed);
    assert!(fresh.fresh(u64::MAX - 1));
}
