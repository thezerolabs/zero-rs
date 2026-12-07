//! The test applications refuse bytes whose lengths would overflow an offset,
//! and sum balances without wrapping.

use std::collections::BTreeMap;

use zero_rs_testkit::Inbox;
use zero_rs_testkit::ledger::State;
use zr_core::{App, Lsn, Position, SnapshotCtx};

fn snap_ctx() -> SnapshotCtx {
    SnapshotCtx::new(
        0,
        Position {
            partition: 0,
            lsn: Lsn(1),
        },
    )
}

/// A snapshot of one mailbox whose name is announced as `len` bytes long.
fn inbox_bytes_with_name_length(len: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(b"name");
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes
}

#[test]
fn an_inbox_snapshot_with_a_name_length_that_overflows_an_offset_is_refused() {
    let offset_of_the_name = 16u64;
    for len in [
        u64::MAX,
        u64::MAX - 8,
        u64::MAX - offset_of_the_name,
        u64::MAX - offset_of_the_name + 1,
        usize::MAX as u64 - offset_of_the_name + 1,
        usize::MAX as u64 / 2,
    ] {
        let bytes = inbox_bytes_with_name_length(len);
        assert!(
            Inbox.restore(&bytes, snap_ctx()).is_err(),
            "a name length of {len:#x} was taken"
        );
    }
}

#[test]
fn an_inbox_snapshot_with_a_name_length_just_past_the_end_is_refused() {
    // The name is 4 bytes and 8 more follow it: 12 bytes after the offset 16.
    for len in [13, 14, 100] {
        let bytes = inbox_bytes_with_name_length(len);
        assert!(
            Inbox.restore(&bytes, snap_ctx()).is_err(),
            "a name length of {len} was taken"
        );
    }
}

#[test]
fn an_inbox_snapshot_that_is_whole_is_still_taken() {
    let bytes = inbox_bytes_with_name_length(4);
    assert!(Inbox.restore(&bytes, snap_ctx()).is_ok());
}

#[test]
fn the_total_of_two_balances_that_pass_the_largest_number_stops_at_it() {
    let state = State {
        accounts: BTreeMap::from([(b"a".to_vec(), u64::MAX), (b"b".to_vec(), 2)]),
        ..State::default()
    };
    assert_eq!(state.total(), u64::MAX);
    let small = State {
        accounts: BTreeMap::from([(b"a".to_vec(), 40), (b"b".to_vec(), 2)]),
        ..State::default()
    };
    assert_eq!(small.total(), 42);
}
