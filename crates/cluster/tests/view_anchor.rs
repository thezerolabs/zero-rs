//! Unit tests for `Bounded::anchor` and `LogAnchor::contains`.

use std::collections::BTreeMap;

use zero_rs_cluster::{Bounded, ReadPoint};
use zr_core::{LogAnchor, LogError, LogReader, Lsn};

struct MapAnchorReader {
    last: Lsn,
    anchors: BTreeMap<Lsn, LogAnchor>,
    corrupt_at: Option<Lsn>,
    out_of_range_at: Option<Lsn>,
}

impl MapAnchorReader {
    fn new(last: Lsn) -> Self {
        Self {
            last,
            anchors: BTreeMap::new(),
            corrupt_at: None,
            out_of_range_at: None,
        }
    }

    fn insert_batch(&mut self, first: u64, count: u32, chain_hash: u64) {
        let anchor = LogAnchor {
            first: Lsn(first),
            count,
            chain_hash,
        };
        for offset in 0..u64::from(count) {
            self.anchors.insert(Lsn(first + offset), anchor);
        }
    }
}

impl LogReader for MapAnchorReader {
    fn last(&self) -> Lsn {
        self.last
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<LogAnchor>, LogError> {
        if self.corrupt_at == Some(at) {
            return Err(LogError::Corrupt {
                lsn: at,
                detail: "synthetic batch corruption".to_string(),
            });
        }
        if self.out_of_range_at == Some(at) {
            return Err(LogError::OutOfRange(at));
        }
        Ok(self.anchors.get(&at).copied())
    }
}

struct DefaultAnchorReader;

impl LogReader for DefaultAnchorReader {
    fn last(&self) -> Lsn {
        Lsn(10)
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

#[test]
fn bounded_anchor_passes_through_within_read_point_and_hides_above_or_below() {
    let mut inner = MapAnchorReader::new(Lsn(10));
    inner.insert_batch(1, 2, 0x1111);
    inner.insert_batch(3, 3, 0x2222);
    inner.insert_batch(6, 2, 0x3333);

    let point = ReadPoint::new();
    let mut bounded = Bounded::new(Box::new(inner), point.clone());

    // Nothing readable yet (point is at 0).
    assert_eq!(bounded.anchor(Lsn::ZERO).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(1)).unwrap(), None);

    // Advance read point to the end of batch 1 (inclusive).
    point.set(Lsn(2));
    let b1 = LogAnchor {
        first: Lsn(1),
        count: 2,
        chain_hash: 0x1111,
    };
    assert_eq!(bounded.anchor(Lsn::ZERO).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(1)).unwrap(), Some(b1));
    assert_eq!(bounded.anchor(Lsn(2)).unwrap(), Some(b1));
    assert_eq!(bounded.anchor(Lsn(3)).unwrap(), None);

    // A batch that straddles the read point is not exposed until whole.
    point.set(Lsn(4));
    assert_eq!(bounded.anchor(Lsn(3)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(4)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(5)).unwrap(), None);

    // Once the read point covers the whole batch, every position in it matches.
    point.set(Lsn(5));
    let b2 = LogAnchor {
        first: Lsn(3),
        count: 3,
        chain_hash: 0x2222,
    };
    for pos in 3..=5 {
        assert_eq!(bounded.anchor(Lsn(pos)).unwrap(), Some(b2));
    }
    assert_eq!(bounded.anchor(Lsn(6)).unwrap(), None);

    // Positions below `first` (released) return None.
    point.set_first(Lsn(3));
    assert_eq!(bounded.anchor(Lsn(1)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(2)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(3)).unwrap(), Some(b2));
}

#[test]
fn bounded_anchor_maps_out_of_range_and_marks_corrupt_suspect() {
    let mut inner = MapAnchorReader::new(Lsn(5));
    inner.insert_batch(1, 1, 0xaaaa);
    inner.out_of_range_at = Some(Lsn(2));
    inner.corrupt_at = Some(Lsn(3));

    let point = ReadPoint::new();
    point.set(Lsn(5));
    let mut bounded = Bounded::new(Box::new(inner), point.clone());

    assert_eq!(bounded.anchor(Lsn(2)).unwrap(), None);
    let err = bounded.anchor(Lsn(3)).unwrap_err();
    assert!(matches!(err, LogError::Corrupt { lsn: Lsn(3), .. }));
    assert_eq!(point.take_suspect(), Some(Lsn(3)));

    let mut plain = DefaultAnchorReader;
    assert_eq!(plain.anchor(Lsn(1)).unwrap(), None);
}

#[test]
fn log_anchor_contains_handles_zero_and_u64_max_without_overflow() {
    let empty = LogAnchor {
        first: Lsn(1),
        count: 0,
        chain_hash: 0,
    };
    assert!(!empty.contains(Lsn(1)));

    let edge = LogAnchor {
        first: Lsn(u64::MAX),
        count: 1,
        chain_hash: 42,
    };
    assert!(edge.contains(Lsn(u64::MAX)));
    assert!(!edge.contains(Lsn(u64::MAX - 1)));

    let span = LogAnchor {
        first: Lsn(10),
        count: 3,
        chain_hash: 99,
    };
    assert!(!span.contains(Lsn(9)));
    assert!(span.contains(Lsn(10)));
    assert!(span.contains(Lsn(12)));
    assert!(!span.contains(Lsn(13)));
}
