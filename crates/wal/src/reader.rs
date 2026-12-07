//! Reading the log from another thread than the writer's.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use zr_core::{LogAnchor, LogError, LogReader, Lsn};

use crate::format::{Format, SEG_HEADER, Scan, Seal, SegReader, records_of, segment_name};
use crate::wal::Shared;

/// What a reader is told of the batch that holds a record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchInfo {
    /// The position of the batch's first record.
    pub first: Lsn,
    /// How many records the batch holds.
    pub count: u32,
    /// The view the batch was written in: 0 in a log on its own, and in a
    /// batch written by zero-rs 0.2.
    pub view: u64,
    /// The chain hash of the batch before it, as this batch names it. `None`
    /// for a batch written by zero-rs 0.2 (format 1), which carries no
    /// chain.
    pub parent_hash: Option<u64>,
    /// The chain hash of this batch. `None` for a batch of format 1.
    pub chain_hash: Option<u64>,
}

/// Where a reader is in a segment.
struct Cursor {
    seq: u64,
    size: u64,
    format: Format,
    reader: SegReader,
    /// The offset of the next batch.
    offset: u64,
    /// The position of that batch's first record.
    next: Lsn,
    /// The chain hash that batch has to name for the batch before it.
    parent: u64,
    /// The segment after this one in the log, as the last seek found it:
    /// its sequence number and the position it starts at. No batch of this
    /// segment may hold a record at or past that position (D481).
    until: Option<(u64, Lsn)>,
}

/// Follows a [`Wal`](crate::Wal) from another thread. It only ever reads
/// records that are durable.
///
/// Every batch it reads is checked against the chain: from the anchor in
/// its segment's header on, and across the boundary from one segment to the
/// next when it has read the first to its end (D296).
pub struct WalReader {
    shared: Arc<Shared>,
    cursor: Option<Cursor>,
    /// The durable position when the read buffer was last known to be fresh.
    seen: u64,
}

impl WalReader {
    pub(crate) fn new(shared: Arc<Shared>) -> WalReader {
        WalReader {
            shared,
            cursor: None,
            seen: 0,
        }
    }

    /// Puts the cursor at or before the batch that holds `lsn`, and tells it
    /// where the segment after its own starts, as the log's list of
    /// segments says now.
    fn seek(&mut self, lsn: Lsn) -> Result<(), LogError> {
        let (info, until) = {
            let segs = self.shared.segments();
            match segs.first() {
                Some(first) if lsn >= first.first => {}
                _ => return Err(LogError::OutOfRange(lsn)),
            }
            let at = segs.partition_point(|s| s.first <= lsn) - 1;
            (
                segs[at],
                segs.get(at + 1).map(|next| (next.seq, next.first)),
            )
        };
        if let Some(c) = self.cursor.as_mut()
            && c.seq == info.seq
            && c.next <= lsn
        {
            c.until = until;
            return Ok(());
        }
        // The cursor read an earlier segment past where this one starts, so
        // the two hold the same positions, which no log writes (D481). The
        // check of each batch against where the next segment starts stops a
        // read before it gets here; this one stays as a backstop.
        if let Some(c) = self.cursor.as_ref()
            && c.seq < info.seq
            && c.next > info.first
        {
            return Err(LogError::Corrupt {
                lsn: info.first,
                detail: format!(
                    "segment {} runs past position {}, where segment {} starts",
                    c.seq, info.first, info.seq
                ),
            });
        }
        // The cursor read the segment before to its end: the chain goes on
        // across the boundary, from that segment's last batch to the anchor
        // in this one's header.
        let broken = self.cursor.as_ref().is_some_and(|c| {
            c.seq + 1 == info.seq
                && c.next == info.first
                && c.format.chained()
                && info.format.chained()
                && c.parent != info.prev_chain_hash
        });
        if broken {
            return Err(LogError::Corrupt {
                lsn: info.first,
                detail: format!(
                    "segment {} does not continue the chain of segment {}",
                    info.seq,
                    info.seq - 1
                ),
            });
        }
        let file = self.shared.dir.open(&segment_name(info.seq)).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                // Released between the lookup and the open.
                LogError::OutOfRange(lsn)
            } else {
                LogError::Io(e)
            }
        })?;
        self.cursor = Some(Cursor {
            seq: info.seq,
            size: info.size,
            format: info.format,
            reader: SegReader::new(
                file,
                Seal::of_segment(info.format, info.kind, self.shared.secret, info.seq),
            ),
            offset: SEG_HEADER as u64,
            next: info.first,
            parent: info.prev_chain_hash,
            until,
        });
        Ok(())
    }

    /// Reads as [`LogReader::read`] does, and tells `visit` about the batch
    /// that holds each record as well: its view and its place in the chain.
    #[allow(
        clippy::type_complexity,
        reason = "the visitor is spelled out, as in LogReader::read"
    )]
    pub fn read_batches(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(&BatchInfo, Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let durable = self.shared.durable.load(Ordering::Acquire);
        if from.0 > durable || max == 0 {
            return Ok(from);
        }
        if durable != self.seen {
            // What was read ahead earlier may have been read while a batch
            // that is durable now was still being written.
            if let Some(c) = &mut self.cursor {
                c.reader.invalidate();
            }
            self.seen = durable;
        }
        let mut left = max;
        let mut at = from;
        while left > 0 && at.0 <= durable {
            self.seek(at)?;
            let Some(c) = self.cursor.as_mut() else { break };
            let scanned = c.reader.scan(c.offset, c.size);
            // A release advances `first_seq` before touching or renaming the
            // segment's file. Checking it after reading ensures a reader in a
            // segment emptied or reused underneath it always gets
            // `OutOfRange`, never corrupt reports or bytes of another life.
            if self.shared.is_released(c.seq) {
                return Err(LogError::OutOfRange(at));
            }
            match scanned? {
                Scan::Frame(batch) => {
                    if let Some(why) = batch.out_of_place(c.format, c.next, c.parent) {
                        return Err(LogError::Corrupt {
                            lsn: c.next,
                            detail: why,
                        });
                    }
                    // A batch that holds a record at or past where the next
                    // segment starts is read no further than its header,
                    // and none of its records is handed out, not even those
                    // before that position: a batch is written whole and
                    // read whole, and this one is in doubt (D481). The error
                    // names where the next segment starts, as the check on
                    // the way into it does.
                    if let Some((seq, starts)) = c.until
                        && batch.first.0 + batch.count as u64 > starts.0
                    {
                        return Err(LogError::Corrupt {
                            lsn: starts,
                            detail: format!(
                                "segment {} runs past position {starts}, where segment {seq} starts",
                                c.seq
                            ),
                        });
                    }
                    let chained = c.format.chained();
                    let info = BatchInfo {
                        first: batch.first,
                        count: batch.count,
                        view: batch.view,
                        parent_hash: chained.then_some(batch.parent),
                        chain_hash: chained.then_some(batch.hash),
                    };
                    let mut whole = true;
                    records_of::<LogError>(c.reader.body(), batch.first, |lsn, payload| {
                        if lsn < at {
                            return Ok(true);
                        }
                        if left == 0 {
                            whole = false;
                            return Ok(false);
                        }
                        visit(&info, lsn, payload)?;
                        left -= 1;
                        at = lsn.next();
                        Ok(true)
                    })?;
                    if whole {
                        c.offset = batch.end;
                        c.next = Lsn(batch.first.0 + batch.count as u64);
                        c.parent = batch.hash;
                    }
                }
                Scan::End => {
                    return Err(LogError::Corrupt {
                        lsn: c.next,
                        detail: format!("segment {} ends before its durable records", c.seq),
                    });
                }
                Scan::Bad { why, .. } => {
                    return Err(LogError::Corrupt {
                        lsn: c.next,
                        detail: why.to_string(),
                    });
                }
                // The open writes the padding of the last batch as zeros
                // (D512): what a reader finds so came after it.
                Scan::Padded { .. } => {
                    return Err(LogError::Corrupt {
                        lsn: c.next,
                        detail: "batch padding is not zero".to_string(),
                    });
                }
            }
        }
        Ok(at)
    }
}

impl LogReader for WalReader {
    fn last(&self) -> Lsn {
        Lsn(self.shared.durable.load(Ordering::Acquire))
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.read_batches(from, max, &mut |_, lsn, payload| visit(lsn, payload))
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.shared.release_before(lsn)
    }

    /// As the log gives it: a release takes a segment out of the list
    /// before it touches its file.
    fn first(&self) -> Option<Lsn> {
        let first = self.shared.segments().first().map(|s| s.first);
        Some(first.unwrap_or_else(|| self.last().next()))
    }

    /// The total length in bytes of the segment files that hold durable
    /// records at or after `from`, or `0` when `from` is past the durable
    /// end.
    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        let durable = self.shared.durable.load(Ordering::Acquire);
        if from.0 > durable {
            return Some(0);
        }
        let segs = self.shared.segments();
        // Exclude a newly rolled segment whose first batch is not durable yet.
        let end = segs.partition_point(|s| s.first.0 <= durable);
        if end == 0 {
            return Some(0);
        }
        let start = segs[..end]
            .partition_point(|s| s.first <= from)
            .saturating_sub(1);
        let bytes = segs[start..end]
            .iter()
            .map(|s| s.size)
            .fold(0u64, u64::saturating_add);
        Some(bytes)
    }

    fn chain_hash_at(&mut self, lsn: Lsn) -> Result<Option<u64>, LogError> {
        if lsn == Lsn::ZERO {
            return Ok(Some(0));
        }
        let durable = self.shared.durable.load(Ordering::Acquire);
        if lsn.0 > durable {
            return Err(LogError::OutOfRange(lsn));
        }
        // Start from the segment header anchor so no prior cursor state leaks
        // into or out of the check walk.
        self.cursor = None;
        let mut found = None;
        let res = self.read_batches(lsn, 1, &mut |info, _, _| {
            found = info.chain_hash;
            Ok(())
        });
        self.cursor = None;
        match res {
            Ok(_) => Ok(found),
            // Released behind a snapshot (before the seek or during the scan):
            // the floor holds unchecked.
            Err(LogError::OutOfRange(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<LogAnchor>, LogError> {
        if at == Lsn::ZERO {
            return Ok(None);
        }
        let durable = self.shared.durable.load(Ordering::Acquire);
        if at.0 > durable {
            return Ok(None);
        }
        // Start from the segment header anchor so no prior cursor state leaks
        // into or out of the anchor walk.
        self.cursor = None;
        let mut found = None;
        let res = self.read_batches(at, 1, &mut |info, _, _| {
            found = info.chain_hash.map(|chain_hash| LogAnchor {
                first: info.first,
                count: info.count,
                chain_hash,
            });
            Ok(())
        });
        self.cursor = None;
        match res {
            Ok(_) => Ok(found),
            Err(LogError::OutOfRange(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }
}
