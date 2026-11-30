//! Reading the log from another thread than the writer's.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use zr_core::{LogError, LogReader, Lsn};

use crate::format::{SEG_HEADER, Scan, SegReader, records_of, segment_name};
use crate::wal::Shared;

/// Where a reader is in a segment.
struct Cursor {
    seq: u64,
    size: u64,
    reader: SegReader,
    /// The offset of the next batch.
    offset: u64,
    /// The position of that batch's first record.
    next: Lsn,
}

/// Follows a [`Wal`](crate::Wal) from another thread. It only ever reads
/// records that are durable.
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

    /// Puts the cursor at or before the batch that holds `lsn`.
    fn seek(&mut self, lsn: Lsn) -> Result<(), LogError> {
        let info = {
            let segs = self.shared.segments();
            match segs.first() {
                Some(first) if lsn >= first.first => {}
                _ => return Err(LogError::OutOfRange(lsn)),
            }
            segs[segs.partition_point(|s| s.first <= lsn) - 1]
        };
        if self
            .cursor
            .as_ref()
            .is_some_and(|c| c.seq == info.seq && c.next <= lsn)
        {
            return Ok(());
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
            reader: SegReader::new(file),
            offset: SEG_HEADER as u64,
            next: info.first,
        });
        Ok(())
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
            match c.reader.scan(c.offset, c.size)? {
                Scan::Frame { first, count, end } => {
                    if first != c.next {
                        return Err(LogError::Corrupt {
                            lsn: c.next,
                            detail: format!("found a batch that starts at {first}"),
                        });
                    }
                    let mut whole = true;
                    records_of::<LogError>(c.reader.body(), first, |lsn, payload| {
                        if lsn < at {
                            return Ok(true);
                        }
                        if left == 0 {
                            whole = false;
                            return Ok(false);
                        }
                        visit(lsn, payload)?;
                        left -= 1;
                        at = lsn.next();
                        Ok(true)
                    })?;
                    if whole {
                        c.offset = end;
                        c.next = Lsn(first.0 + count as u64);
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
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.shared.release_before(lsn)
    }
}
