//! What a revoked view gives back.
//!
//! This binary counts the bytes in use through its global allocator, so it
//! holds a single test: another running beside it would move the count.

use std::sync::Arc;
use std::time::Duration;

use zero_rs_state::{Estimate, ExpiredReason, Page, ReadError, ReaderSettings, Readers, Snapshot};
use zr_base::alloc::Counting;
use zr_core::{KeyRange, Lsn, TableId};
use zr_io::{Clock, SimClock};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

/// The memory a version of the store keeps that no other version shares.
const BALLAST: usize = 16 << 20;

/// A version that keeps a block of memory of its own.
struct Heavy {
    position: Lsn,
    ballast: Vec<u8>,
}

impl Snapshot for Heavy {
    fn position(&self) -> Lsn {
        self.position
    }

    fn kept(&self, older: Lsn) -> u64 {
        // Each version keeps a whole block of its own.
        self.position.0.saturating_sub(older.0) * BALLAST as u64
    }

    fn get(&self, _table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        out.clear();
        let index = key.first().copied().unwrap_or(0) as usize;
        out.push(self.ballast[index]);
        Ok(true)
    }

    fn count(&self, _table: TableId, _key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        lanes.fill(0);
        Ok(false)
    }

    fn scan(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _after: Option<&[u8]>,
        _page: &mut Page,
    ) -> Result<bool, ReadError> {
        Ok(true)
    }

    fn splits(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        out.clear();
        Ok(())
    }

    fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        Ok(Estimate::default())
    }
}

fn heavy(position: u64) -> Arc<dyn Snapshot> {
    Arc::new(Heavy {
        position: Lsn(position),
        ballast: vec![position as u8; BALLAST],
    })
}

#[test]
fn revoked_view_gives_memory_back() {
    let clock = SimClock::new(0);
    let mut settings = ReaderSettings::default();
    settings.view_hold = Duration::from_secs(1);
    settings.view_bytes = u64::MAX;
    let readers = Readers::new(settings, Arc::new(clock.clone()));
    let reader = readers.reader();

    assert!(readers.publish(heavy(1), clock.now()).is_ok());
    let view = reader.view().unwrap();
    let mut out = Vec::with_capacity(8);
    assert!(view.get(TableId(1), &[3], &mut out).unwrap());
    assert_eq!(out, [1]);

    // The newest version moves on: only the view's hold keeps the first.
    assert!(readers.publish(heavy(2), clock.now()).is_ok());
    let kept = ALLOCATOR.bytes();
    assert!(kept >= 2 * BALLAST, "{kept}");

    clock.advance(Duration::from_secs(1).as_nanos() as u64);
    assert_eq!(readers.housekeep(clock.now()), 1);
    let after = ALLOCATOR.bytes();
    assert!(
        kept.saturating_sub(after) >= BALLAST,
        "the revoked version's memory is given back while its view lives: {kept} then {after}"
    );

    // The view still lives, and is told why it reads nothing.
    match view.get(TableId(1), &[3], &mut out) {
        Err(ReadError::Expired(expired)) => {
            assert_eq!(expired.position, Lsn(1));
            assert_eq!(expired.reason, ExpiredReason::Time);
        }
        other => panic!("expected the view to be expired, got {other:?}"),
    }
    drop(view);
}
