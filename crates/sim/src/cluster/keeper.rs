//! What stands in for an application's standby beside each replica of a
//! simulated group that serves none.
//!
//! A keeper reads its replica's committed log through the replica's read
//! point, as a standby does, and folds every record into a digest. Every so
//! many records it saves a snapshot of the digest with the store a runtime
//! uses, in [`CLUSTER_SNAP_DIR`](super::CLUSTER_SNAP_DIR), tells the
//! replica, and has the log released behind the snapshot before its newest,
//! as a standby asks: a replica releases only behind a durable snapshot,
//! and a peer that needs what it released is sent one. A keeper whose
//! replica installed a snapshot from a peer starts again from it.
//!
//! A snapshot holds the digest, the position it was taken at, and padding
//! that follows from both, so that it travels to a peer in several chunks
//! and a keeper that starts from it checks every byte. Once the group has
//! settled, every keeper and every snapshot on every disk must hold what the
//! settled log gives.
//!
//! A keeper stops in one of two ways ([`Stop`]). A call the disk refused,
//! a read, a creation or a directory sync that failed, breaks no rule: the
//! keeper stops and its replica's machine starts again, as it does after a
//! write of the replica's own that failed. What a keeper read or restored
//! that does not hold together is a rule that broke.

use zr_base::crc::crc32c;
use zr_cluster::{Bounded, MemberRole, OpenReader, Output, ReadPoint, Replica, Role};
use zr_core::record::RecordView;
use zr_core::{LogError, LogReader, Lsn, Nanos, SnapshotStore, StoreError, Timestamp};

use crate::snapshots::SnapshotFiles;

/// The digest of the empty log.
pub(crate) const EMPTY: u64 = 0xcbf2_9ce4_8422_2325;
/// The most records a keeper reads at each turn.
const TURN: usize = 256;

/// Why a keeper cannot go on.
#[derive(Debug)]
pub(crate) enum Stop {
    /// The disk refused a call. Nothing the keeper holds is wrong.
    Refused(String),
    /// What it read or restored does not hold together.
    Broken(String),
}

impl Stop {
    /// A call of the snapshot store that failed while the keeper was doing
    /// `what`, or at its start if `what` is empty.
    fn store(what: &str, e: StoreError) -> Stop {
        let said = said(what, &e);
        match e {
            StoreError::Io(_) => Stop::Refused(said),
            _ => Stop::Broken(said),
        }
    }

    /// A call of the log that failed, likewise.
    fn log(what: &str, e: LogError) -> Stop {
        let said = said(what, &e);
        match e {
            LogError::Io(_) => Stop::Refused(said),
            _ => Stop::Broken(said),
        }
    }
}

fn said(what: &str, e: &dyn std::fmt::Display) -> String {
    if what.is_empty() {
        e.to_string()
    } else {
        format!("{what}: {e}")
    }
}

/// The digest of the log up to `lsn`, whose record is `record`, from the
/// digest of the log up to the position before it.
pub(crate) fn fold(digest: u64, lsn: Lsn, record: &[u8]) -> u64 {
    (digest ^ u64::from(crc32c(record)) ^ lsn.0.rotate_left(32)).wrapping_mul(0x0000_0100_0000_01b3)
}

fn padding(digest: u64, k: usize) -> u8 {
    (digest.rotate_left((k % 64) as u32) as u8) ^ (k as u8)
}

/// The bytes of a snapshot taken at `at` of a log whose digest there is
/// `digest`, with `pad` bytes of padding.
pub(crate) fn snapshot(digest: u64, at: Lsn, pad: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16 + pad);
    bytes.extend_from_slice(&digest.to_le_bytes());
    bytes.extend_from_slice(&at.0.to_le_bytes());
    bytes.extend((0..pad).map(|k| padding(digest, k)));
    bytes
}

/// The digest a snapshot taken at `lsn` holds, if its bytes are what a
/// keeper with `pad` bytes of padding saves there.
pub(crate) fn digest_of(lsn: Lsn, bytes: &[u8], pad: usize) -> Option<u64> {
    if bytes.len() != 16 + pad {
        return None;
    }
    let digest = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let at = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let padded = bytes[16..]
        .iter()
        .enumerate()
        .all(|(k, &b)| b == padding(digest, k));
    (at == lsn.0 && padded).then_some(digest)
}

/// The keeper of one replica, while the replica runs.
pub(crate) struct Keeper {
    point: ReadPoint,
    open: OpenReader,
    reader: Bounded,
    files: SnapshotFiles,
    store: Box<dyn SnapshotStore>,
    /// It saves a snapshot once it has folded this many records since its
    /// last one.
    every: u64,
    pad: usize,
    /// The last position folded, and the digest of the log up to it.
    at: Lsn,
    digest: u64,
    /// Where its newest snapshot and the one before were taken.
    newest: Lsn,
    older: Lsn,
    /// Digest captured at `newest`.
    newest_digest: u64,
    /// Record timestamp and closed incarnation boundaries folded up to `at`.
    at_ts: Timestamp,
    at_incarnations: Vec<(u32, Lsn, u64)>,
    /// Record timestamp and closed incarnation boundaries captured at `newest`.
    newest_ts: Timestamp,
    newest_incarnations: Vec<(u32, Lsn, u64)>,
    /// Whether `restore()` just loaded `newest` and needs its cached metadata.
    needs_seed: bool,
    /// Whether `newest` was just saved locally and should be recorded.
    saved_dirty: bool,
    /// Number of peer snapshot installs (`Replica::counters().installed`) this
    /// keeper has already restored from.
    installed_seen: u64,
}

/// Saved snapshot metadata returned by [`Keeper::take_saved_meta`].
pub(crate) type SavedMeta = (Lsn, u64, Timestamp, Vec<super::IncarnationBoundary>);

impl Keeper {
    /// A keeper that reads the log `open` opens and keeps its snapshots in
    /// `files`, from the newest snapshot there, or from the start.
    pub(crate) fn start(
        open: OpenReader,
        files: SnapshotFiles,
        every: u64,
        pad: usize,
    ) -> Result<Keeper, Stop> {
        let point = ReadPoint::new();
        let reader = Bounded::new((open)().map_err(|e| Stop::log("", e))?, point.clone());
        let store = files.open().map_err(|e| Stop::store("", e))?;
        let mut keeper = Keeper {
            point,
            open,
            reader,
            files,
            store,
            every,
            pad,
            at: Lsn::ZERO,
            digest: EMPTY,
            newest: Lsn::ZERO,
            older: Lsn::ZERO,
            newest_digest: EMPTY,
            at_ts: Timestamp(0),
            at_incarnations: Vec::new(),
            newest_ts: Timestamp(0),
            newest_incarnations: Vec::new(),
            needs_seed: false,
            saved_dirty: false,
            installed_seen: 0,
        };
        keeper.restore()?;
        Ok(keeper)
    }

    /// Where it has folded the log up to, and the digest there.
    pub(crate) fn state(&self) -> (Lsn, u64) {
        (self.at, self.digest)
    }

    /// Returns `(lsn, digest)` when the keeper just restored a snapshot and
    /// needs its timestamp/incarnation metadata seeded from the world archive.
    pub(crate) fn take_needs_seed(&mut self) -> Option<(Lsn, u64)> {
        if !self.needs_seed || self.newest == Lsn::ZERO {
            return None;
        }
        self.needs_seed = false;
        Some((self.newest, self.newest_digest))
    }

    /// Returns `(lsn, digest, ts, incarnations)` when the keeper just saved a
    /// new snapshot locally.
    pub(crate) fn take_saved_meta(&mut self) -> Option<SavedMeta> {
        if !self.saved_dirty || self.newest == Lsn::ZERO {
            return None;
        }
        self.saved_dirty = false;
        Some((
            self.newest,
            self.newest_digest,
            self.newest_ts,
            self.newest_incarnations.clone(),
        ))
    }

    /// Seeds the keeper's timestamp and incarnation boundaries after a restore
    /// from a snapshot at `self.newest`.
    pub(crate) fn seed_meta(&mut self, ts: Timestamp, incarnations: Vec<(u32, Lsn, u64)>) {
        if ts > self.at_ts {
            self.at_ts = ts;
        }
        if self.at_incarnations.is_empty() {
            self.at_incarnations = incarnations.clone();
        }
        self.newest_ts = ts;
        self.newest_incarnations = incarnations;
    }

    /// Starts again from the newest snapshot on the disk, or from the start
    /// of the log if there is none. The store is opened again, so that it
    /// knows of a snapshot installed from a peer.
    fn restore(&mut self) -> Result<(), Stop> {
        let (mut store, held) = self
            .files
            .open_with_held()
            .map_err(|e| Stop::store("", e))?;
        let (at, digest) = match store.latest().map_err(|e| Stop::store("", e))? {
            Some((lsn, bytes)) => {
                let digest = digest_of(lsn, &bytes, self.pad).ok_or_else(|| {
                    Stop::Broken(format!(
                        "the snapshot at {lsn} does not hold what a keeper saves"
                    ))
                })?;
                (lsn, digest)
            }
            None => (Lsn::ZERO, EMPTY),
        };
        let mut older = Lsn::ZERO;
        if at > Lsn::ZERO {
            for lsn in held.into_iter().rev().filter(|&lsn| lsn < at) {
                if store.check(lsn).map_err(|e| Stop::store("", e))? {
                    older = lsn;
                    break;
                }
            }
        }
        self.store = store;
        self.reader = Bounded::new(
            (self.open)().map_err(|e| Stop::log("", e))?,
            self.point.clone(),
        );
        self.at = at;
        self.digest = digest;
        self.newest = at;
        self.older = older;
        self.newest_digest = digest;
        self.at_ts = Timestamp(0);
        self.at_incarnations.clear();
        self.newest_ts = Timestamp(0);
        self.newest_incarnations.clear();
        self.needs_seed = at > Lsn::ZERO;
        self.saved_dirty = false;
        Ok(())
    }

    /// Brings the keeper in line with its replica after a call into it, at
    /// the replica's time `now`: it moves the read point, starts again from
    /// a snapshot if the log now starts past it, folds what it can read,
    /// has a batch it found damaged read back, saves a snapshot when one is
    /// due, and has the log released behind its older snapshot. Fails if
    /// the disk refused a call, or if what it read or restored does not
    /// hold together.
    pub(crate) fn turn(
        &mut self,
        now: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        mut lookup_meta: impl FnMut(Lsn, u64) -> Option<(Timestamp, Vec<super::IncarnationBoundary>)>,
    ) -> Result<(), Stop> {
        self.point.set_first(replica.base().next());
        self.point.set(replica.readable());
        let installed = replica.counters().installed;
        let need = replica.base().max(replica.snapshot_needed_at());
        let restored = if self.at < need {
            if replica.needs_snapshot() {
                return Ok(());
            }
            self.restore()?;
            self.installed_seen = installed;
            if self.at < replica.base() {
                if replica.need_snapshot(now, out) {
                    return Ok(());
                }
                if replica.role() == Role::Stopped
                    || replica.member_role() == MemberRole::Retired
                    || replica.is_idle()
                {
                    return Ok(());
                }
                return Err(Stop::Broken(format!(
                    "the log starts after {}, and the newest snapshot on the disk is at {}",
                    replica.base(),
                    self.at
                )));
            }
            true
        } else if !replica.needs_snapshot()
            && (installed > self.installed_seen
                || replica.snapshot() > self.at
                || replica.snapshot() > self.newest)
        {
            self.restore()?;
            self.installed_seen = installed;
            true
        } else {
            false
        };
        if restored && let Some((lsn, digest)) = self.take_needs_seed() {
            if let Some((ts, incs)) = lookup_meta(lsn, digest) {
                self.seed_meta(ts, incs.clone());
                replica.note_time(lsn, ts, &incs);
            } else {
                replica.note_time(lsn, Timestamp(0), &[]);
            }
        }
        let (mut at, mut digest, mut gap) = (self.at, self.digest, None);
        let mut at_ts = self.at_ts;
        let mut new_incs: Vec<(u32, Lsn, u64)> = Vec::new();
        let read = self.reader.read(at.next(), TURN, &mut |lsn, record| {
            if lsn != at.next() {
                gap = Some(lsn);
                return Err(LogError::OutOfRange(lsn));
            }
            if let Ok(view) = RecordView::parse(record) {
                if view.at > at_ts {
                    at_ts = view.at;
                }
                if let Some(body) = view.incarnation
                    && body.incarnation > 0
                {
                    new_incs.push((body.incarnation - 1, body.boundary, body.decided_at));
                }
            }
            digest = fold(digest, lsn, record);
            at = lsn;
            Ok(())
        });
        if let Some(lsn) = gap {
            return Err(Stop::Broken(format!(
                "it was given position {lsn} after {at}"
            )));
        }
        if let Err(e) = read {
            let what = format!("it could not read the log after {at}");
            return Err(Stop::log(&what, e));
        }
        self.at = at;
        self.digest = digest;
        self.at_ts = at_ts;
        for entry in new_incs {
            if self
                .at_incarnations
                .last()
                .is_none_or(|&(j, _, _)| j < entry.0)
            {
                self.at_incarnations.push(entry);
            }
        }
        if let Some(lsn) = self.point.take_suspect() {
            replica.suspect(lsn, out);
        }
        let log_full_without_older = self.older == Lsn::ZERO
            && self.at > self.newest
            && replica.batches().count() >= replica.config().max_batches;
        if self.at.0 >= self.newest.0.saturating_add(self.every) || log_full_without_older {
            let bytes = snapshot(self.digest, self.at, self.pad);
            let what = format!("it could not save a snapshot at {}", self.at);
            self.store
                .save(self.at, &bytes)
                .map_err(|e| Stop::store(&what, e))?;
            self.older = self.newest;
            self.newest = self.at;
            self.newest_digest = self.digest;
            self.newest_ts = self.at_ts;
            self.newest_incarnations = self.at_incarnations.clone();
            self.saved_dirty = true;
        }
        replica.snapshot_saved(self.newest);
        let floor = if self.older > Lsn::ZERO {
            self.older.max(replica.base())
        } else {
            self.newest.max(replica.base())
        };
        replica.set_local_replay_floor(floor);
        replica.release(now, self.older, out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keeper_snapshot_reads_back_only_whole_and_at_its_position() {
        let mut digest = EMPTY;
        for (k, record) in [&b"one"[..], b"two", b""].iter().enumerate() {
            digest = fold(digest, Lsn(k as u64 + 1), record);
        }
        let bytes = snapshot(digest, Lsn(3), 300);
        assert_eq!(digest_of(Lsn(3), &bytes, 300), Some(digest));
        assert_eq!(digest_of(Lsn(4), &bytes, 300), None);
        assert_eq!(digest_of(Lsn(3), &bytes, 299), None);
        for at in [0, 7, 16, 200, 315] {
            let mut damaged = bytes.clone();
            damaged[at] ^= 0x08;
            let read = digest_of(Lsn(3), &damaged, 300);
            assert!(read.is_none_or(|d| d != digest), "byte {at}");
        }
    }
}
