//! The least a log must take in one append.
//!
//! Every log must take a timer's record with no facts and no key, 28 bytes
//! with its frame, and a smaller one is refused at open with
//! [`EngineError::LogTooSmall`], before the snapshot or the log is read. A
//! replication group's log must take the longest group record too, 6,052
//! bytes with its frame: the engine a member builds when it becomes the
//! primary refuses a smaller one, and the replica's configuration refuses a
//! batch too small for it first (both tested in their crates). A log that is
//! not a group's may take less, and a change too long for it is refused
//! `TooLarge`.

use std::sync::Arc;

use zr_core::record::GROUP_BODY_MAX;
use zr_core::{Lsn, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::Ledger;

use zero_rs_engine::{Core, Engine, EngineConfig, EngineError};

type E = Engine<Ledger, u64, ()>;

/// The figures of a refusal for a log too small, or what else it was.
fn too_small(opened: Result<E, EngineError>) -> (usize, usize, &'static str) {
    match opened {
        Ok(_) => panic!("the log was opened"),
        Err(EngineError::LogTooSmall {
            takes,
            needs,
            record,
        }) => (takes, needs, record),
        Err(other) => panic!("refused for another reason: {other}"),
    }
}

#[test]
fn a_log_too_small_is_refused_at_open_before_the_snapshot_is_read() {
    // Bytes that are no snapshot: read, they would be refused as one.
    let snapshot = [0xEE; 64];
    let opened: Result<E, EngineError> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(MemLog::with_max_batch(27)),
        Some((Lsn(1), &snapshot[..])),
        EngineConfig::default(),
    );
    let refusal = too_small(opened);
    assert_eq!(
        refusal,
        (27, 28, "a timer's record with no facts and no key")
    );
    let why = EngineError::LogTooSmall {
        takes: refusal.0,
        needs: refusal.1,
        record: refusal.2,
    }
    .to_string();
    assert_eq!(
        why,
        "the log takes at most 27 bytes in one append, and a timer's record with no facts and \
         no key takes 28 with its frame"
    );
}

#[test]
fn a_log_too_small_is_refused_when_an_engine_is_built_from_a_core() {
    let cfg = EngineConfig::default();
    let core =
        |cfg: &EngineConfig| Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
    let opened: Result<E, EngineError> = Engine::from_core(
        core(&cfg),
        (),
        Box::new(MemLog::with_max_batch(27)),
        cfg.clone(),
    );
    assert_eq!(too_small(opened).1, 28);
    let opened: Result<E, EngineError> =
        Engine::from_core(core(&cfg), (), Box::new(MemLog::with_max_batch(28)), cfg);
    assert!(opened.is_ok(), "a log of 28 bytes opens");
}

#[test]
fn a_log_that_is_not_a_groups_may_take_less_and_refuses_a_change_too_long_for_it() {
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(MemLog::with_max_batch(1_024)),
        None,
        EngineConfig::default(),
    )
    .expect("a log of 1,024 bytes opens");
    let refusal = e
        .change(&[7; GROUP_BODY_MAX])
        .expect_err("the change is too long for the log");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    assert_eq!(e.assigned(), Lsn(0));
}
