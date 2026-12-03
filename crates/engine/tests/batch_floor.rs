//! The least a replication group's log must take in one append: the longest
//! group record with its frame, 6,052 bytes, so that every change of the
//! group's members can be written. An engine told that its log is a group's
//! refuses at open one that takes fewer, with the reason. A log that is not
//! a group's may take fewer, down to a timer's record with no facts and no
//! key.

use std::sync::Arc;

use zr_core::record::{GROUP_BODY_MAX, GROUP_RECORD_MAX};
use zr_core::{LogError, Lsn, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::Ledger;

use zero_rs_engine::{Engine, EngineConfig, EngineError};

type E = Engine<Ledger, u64, ()>;

/// An engine on an empty log that takes `max` bytes in one append, told
/// whether the log is a replication group's.
fn open(max: usize, group_log: bool) -> Result<E, EngineError> {
    Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(MemLog::with_max_batch(max)),
        None,
        EngineConfig {
            group_log,
            ..EngineConfig::default()
        },
    )
}

#[test]
fn a_groups_log_that_takes_less_than_the_longest_group_record_is_refused_at_open() {
    assert_eq!(GROUP_RECORD_MAX + 4, 6_052);
    let why = match open(6_051, true) {
        Ok(_) => panic!("a group's log of 6,051 bytes was opened"),
        Err(EngineError::Log(LogError::Io(e))) => {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
            e.to_string()
        }
        Err(other) => panic!("refused for another reason: {other}"),
    };
    assert!(why.contains("6051") && why.contains("6052"), "{why}");
}

#[test]
fn a_groups_log_that_takes_the_longest_group_record_opens_and_takes_the_longest_change() {
    let mut e = open(6_052, true).expect("a group's log of 6,052 bytes opens");
    assert_eq!(e.change(&[7; GROUP_BODY_MAX]), Ok(Lsn(1)));
}

#[test]
fn a_log_that_is_not_a_groups_may_take_less_and_refuses_a_change_too_long_for_it() {
    let mut e = open(1_024, false).expect("a log of 1,024 bytes opens");
    let refusal = e
        .change(&[7; GROUP_BODY_MAX])
        .expect_err("the change is too long for the log");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    assert_eq!(e.assigned(), Lsn(0));
}
