//! Durable per-partition [`ErasureGate`] driver for both replicated group
//! partitions and single-node partitions.
//!
//! Persists `erasure_gate.bin` (`ZREG0002`, CRC-32C-verified, atomically
//! renamed; still reads `ZREG0001`) in the partition's metadata directory
//! once erasure gate state has been recorded, preserving elapsed
//! `erase_deadline` progress and high-water erasure/destruction LSNs across
//! restarts even when [`Clock::now`] resets to zero on reboot.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_base::crc32c;
use zr_cluster::{DestroyReason, ErasureAction, ErasureEntry, ErasureGate, ErasurePhase};
use zr_core::{
    App, CodecCtx, DecodeOutcome, EraseKeyStore, KeyDestroyReason, LogReader, Lsn, Nanos,
    PartitionId, PartitionRule, Position, StoreError,
};
use zr_io::{Clock, Dir};

pub(crate) const ERASURE_GATE_FILE: &str = "erasure_gate.bin";
pub(crate) const ERASURE_GATE_TMP: &str = "erasure_gate.bin.tmp";

const GATE_MAGIC_V1: &[u8; 8] = b"ZREG0001";
const GATE_MAGIC: &[u8; 8] = b"ZREG0002";
const MAX_GATE_FILE_BYTES: usize = 64 << 20;
const SCAN_BATCH_RECORDS: usize = 1024;

fn map_reason(reason: DestroyReason) -> KeyDestroyReason {
    match reason {
        DestroyReason::LowWaterPassed => KeyDestroyReason::LowWaterPassed,
        DestroyReason::DeadlineElapsed => KeyDestroyReason::DeadlineElapsed,
    }
}

pub(crate) struct RuntimeErasureGate {
    partition: PartitionId,
    gate: ErasureGate,
    meta_dir: Option<Arc<dyn Dir>>,
    key_store: Option<Arc<dyn EraseKeyStore>>,
    clock_offset: u64,
    max_scanned_lsn: Lsn,
    max_erasure_lsn: Arc<AtomicU64>,
    max_destroyed_lsn: Lsn,
    actions: Vec<ErasureAction>,
    dirty: bool,
    persisted: bool,
}

impl RuntimeErasureGate {
    pub(crate) fn open(
        partition: PartitionId,
        erase_deadline_ns: Nanos,
        meta_dir: Option<Arc<dyn Dir>>,
        key_store: Option<Arc<dyn EraseKeyStore>>,
        clock: &dyn Clock,
        max_erasure_lsn: Arc<AtomicU64>,
    ) -> Result<RuntimeErasureGate, StoreError> {
        let gate = ErasureGate::new(erase_deadline_ns.max(1))
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let mut driver = RuntimeErasureGate {
            partition,
            gate,
            meta_dir,
            key_store,
            clock_offset: 0,
            max_scanned_lsn: Lsn::ZERO,
            max_erasure_lsn,
            max_destroyed_lsn: Lsn::ZERO,
            actions: Vec::new(),
            dirty: false,
            persisted: false,
        };
        driver.load_from_disk(clock)?;
        Ok(driver)
    }

    pub(crate) fn max_erasure_lsn_shared(&self) -> Arc<AtomicU64> {
        self.max_erasure_lsn.clone()
    }

    pub(crate) fn max_scanned_lsn(&self) -> Lsn {
        self.max_scanned_lsn
    }

    pub(crate) fn has_entries(&self) -> bool {
        !self.gate.is_empty()
    }

    /// Reconciles persisted gate state against the partition's durable log
    /// floor at boot, cancelling any uncommitted entries above `durable_floor`
    /// and clamping `max_scanned_lsn` if an unclosed crash cut truncated tail
    /// batches.
    pub(crate) fn reconcile_boot(&mut self, durable_floor: Lsn, clock: &dyn Clock) {
        let cancelled = self
            .gate
            .cancel_uncommitted_from(self.partition, durable_floor.next());
        let clamped_scan = self.max_scanned_lsn > durable_floor;
        if clamped_scan {
            self.max_scanned_lsn = durable_floor;
        }
        if cancelled == 0 && !clamped_scan {
            return;
        }
        let mut max_lsn = self.max_destroyed_lsn.0;
        for entry in self.gate.entries() {
            max_lsn = max_lsn.max(entry.at.lsn.0);
        }
        self.max_erasure_lsn.store(max_lsn, Ordering::Release);
        if self.persisted || !self.gate.is_empty() {
            self.dirty = self.persist(clock).is_err();
        }
    }

    #[inline]
    fn gate_now(&self, clock: &dyn Clock) -> Nanos {
        clock.now().saturating_add(self.clock_offset)
    }

    /// Scans committed WAL records in `(self.max_scanned_lsn..=up_to]` for
    /// [`App::erases`] facts (and pre-`q` facts already marked erased by a
    /// destroyed key in `key_store`), scheduling them into the gate.
    pub(crate) fn scan_with_reader<A: App>(
        &mut self,
        reader: &mut dyn LogReader,
        up_to: Lsn,
        app: &A,
        rule: PartitionRule,
    ) {
        if up_to <= self.max_scanned_lsn {
            return;
        }
        let mut cursor = self
            .max_scanned_lsn
            .next()
            .max(reader.first().unwrap_or(Lsn(1)));
        if cursor > up_to {
            self.max_scanned_lsn = up_to;
            return;
        }
        while cursor <= up_to {
            let remaining = usize::try_from(up_to.0 - cursor.0 + 1).unwrap_or(usize::MAX);
            let limit = remaining.min(SCAN_BATCH_RECORDS);
            let mut visited_any = false;
            let mut last_visited = self.max_scanned_lsn;
            let partition = self.partition;
            let res = reader.read(cursor, limit, &mut |lsn, payload| {
                if lsn > up_to {
                    return Err(zr_core::LogError::Stopped);
                }
                visited_any = true;
                last_visited = lsn;
                if let Ok((_, view)) = zr_wal::parse_enveloped_record_view(payload)
                    && view.system.is_none()
                    && view.incarnation.is_none()
                {
                    let ctx = CodecCtx::new(partition, view.key, Position { partition, lsn });
                    let fact_count = view.fact_count();
                    for (idx, fact_bytes) in view.facts().enumerate() {
                        let fact_ctx = ctx.with_fact_position(idx as u32, fact_count);
                        match app.decode_fact(fact_bytes, &fact_ctx) {
                            Ok(DecodeOutcome::Value(fact)) => {
                                if let Some(pk) = app.erases(&fact) {
                                    let pos = Position { partition, lsn };
                                    if self.gate.schedule(pk.to_vec(), pos) == Ok(true) {
                                        self.dirty = true;
                                    }
                                    self.max_erasure_lsn.fetch_max(lsn.0, Ordering::AcqRel);
                                }
                            }
                            Ok(DecodeOutcome::Erased { by })
                                if by.partition == partition && by.lsn > lsn =>
                            {
                                if let Ok(pk) = rule.placement_key(view.key)
                                    && self
                                        .key_store
                                        .as_ref()
                                        .is_some_and(|ks| ks.is_scope_destroyed(pk, by))
                                {
                                    if self.gate.schedule(pk.to_vec(), by) == Ok(true) {
                                        self.dirty = true;
                                    }
                                    self.max_erasure_lsn.fetch_max(by.lsn.0, Ordering::AcqRel);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Ok(())
            });
            if visited_any && last_visited > self.max_scanned_lsn {
                self.max_scanned_lsn = last_visited;
                cursor = last_visited.next();
            } else {
                match res {
                    Ok(next) if next > cursor => {
                        self.max_scanned_lsn = self.max_scanned_lsn.max(up_to.min(Lsn(next.0 - 1)));
                        cursor = next;
                    }
                    _ => break,
                }
            }
        }
    }

    /// Steps the erasure gate against `durable_commit`, `replay_low_water`, and
    /// `clock`, invoking [`EraseKeyStore`] hooks on transitions and persisting
    /// `erasure_gate.bin` when state changes.
    pub(crate) fn step(&mut self, durable_commit: Lsn, replay_low_water: Lsn, clock: &dyn Clock) {
        if self.gate.is_empty() {
            if self.dirty && self.persist(clock).is_ok() {
                self.dirty = false;
            }
            return;
        }
        let before_len = self.gate.len();
        let now = self.gate_now(clock);
        self.actions.clear();
        self.gate.step(
            self.partition,
            durable_commit,
            replay_low_water,
            now,
            &mut self.actions,
        );
        if !self.actions.is_empty() || self.gate.len() != before_len {
            self.dirty = true;
            for action in self.actions.drain(..) {
                match action {
                    ErasureAction::Tombstone { key_id, at } => {
                        if let Some(ks) = &self.key_store {
                            let _ = ks.tombstone_scope(&key_id, at);
                        }
                    }
                    ErasureAction::Destroy { key_id, at, reason } => {
                        self.max_destroyed_lsn = self.max_destroyed_lsn.max(at.lsn);
                        if let Some(ks) = &self.key_store {
                            let _ = ks.destroy_scope(&key_id, at, map_reason(reason));
                        }
                    }
                }
            }
        }
        if self.dirty && self.persist(clock).is_ok() {
            self.dirty = false;
        }
    }

    /// Returns the highest erasure LSN strictly above `local_pos` whose scope
    /// key has already been destroyed (either by this gate or in `key_store`),
    /// or `Lsn::ZERO` when no destroyed scope lies ahead of `local_pos`.
    pub(crate) fn destroyed_snapshot_floor(&self, local_pos: Lsn) -> Lsn {
        let mut floor = if self.max_destroyed_lsn > local_pos {
            self.max_destroyed_lsn
        } else {
            Lsn::ZERO
        };
        for entry in self.gate.entries() {
            if entry.at.partition != self.partition || entry.at.lsn <= local_pos {
                continue;
            }
            let destroyed = matches!(entry.phase, ErasurePhase::Destroyed { .. })
                || self
                    .key_store
                    .as_ref()
                    .is_some_and(|ks| ks.is_scope_destroyed(&entry.key_id, entry.at));
            if destroyed && entry.at.lsn > floor {
                floor = entry.at.lsn;
            }
        }
        floor
    }

    fn load_from_disk(&mut self, clock: &dyn Clock) -> Result<(), StoreError> {
        let Some(dir) = &self.meta_dir else {
            return Ok(());
        };
        if !dir.exists(ERASURE_GATE_FILE)? {
            return Ok(());
        }
        let file = match dir.open(ERASURE_GATE_FILE) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let off = buf.len() as u64;
            match file.read_at(off, &mut chunk)? {
                0 => break,
                n => {
                    if buf.len() + n > MAX_GATE_FILE_BYTES {
                        return Err(StoreError::Corrupt(
                            "erasure_gate.bin exceeds maximum size".to_string(),
                        ));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        if buf.len() < 44 {
            return Err(StoreError::Corrupt(
                "erasure_gate.bin truncated".to_string(),
            ));
        }
        let (body, crc_bytes) = buf.split_at(buf.len() - 4);
        let expected_crc = u32::from_le_bytes(crc_bytes.try_into().unwrap());
        if crc32c(body) != expected_crc {
            return Err(StoreError::Corrupt(
                "erasure_gate.bin CRC-32C mismatch".to_string(),
            ));
        }
        let magic = &body[..8];
        if magic != GATE_MAGIC && magic != GATE_MAGIC_V1 {
            return Err(StoreError::Corrupt(
                "erasure_gate.bin invalid magic".to_string(),
            ));
        }
        let stored_part = u32::from_le_bytes(body[8..12].try_into().unwrap());
        if stored_part != self.partition {
            return Err(StoreError::Corrupt(format!(
                "erasure_gate.bin partition mismatch: expected {}, got {stored_part}",
                self.partition
            )));
        }
        let saved_gate_now = u64::from_le_bytes(body[12..20].try_into().unwrap());
        let saved_wall_ns = u64::from_le_bytes(body[20..28].try_into().unwrap());
        let saved_max_scanned = u64::from_le_bytes(body[28..36].try_into().unwrap());
        let (saved_max_erasure, saved_max_destroyed, count, mut rest) = if magic == GATE_MAGIC {
            if body.len() < 56 {
                return Err(StoreError::Corrupt(
                    "erasure_gate.bin v2 truncated".to_string(),
                ));
            }
            (
                u64::from_le_bytes(body[36..44].try_into().unwrap()),
                u64::from_le_bytes(body[44..52].try_into().unwrap()),
                u32::from_le_bytes(body[52..56].try_into().unwrap()) as usize,
                &body[56..],
            )
        } else {
            (
                0u64,
                0u64,
                u32::from_le_bytes(body[36..40].try_into().unwrap()) as usize,
                &body[40..],
            )
        };

        let boot_mono = clock.now();
        let boot_wall = clock.wall().0;
        let offline_elapsed = boot_wall.saturating_sub(saved_wall_ns);
        let target_gate_now = saved_gate_now.saturating_add(offline_elapsed);
        self.clock_offset = target_gate_now.saturating_sub(boot_mono);
        self.max_scanned_lsn = Lsn(saved_max_scanned);
        self.max_erasure_lsn
            .fetch_max(saved_max_erasure, Ordering::AcqRel);
        self.max_destroyed_lsn = self.max_destroyed_lsn.max(Lsn(saved_max_destroyed));
        self.persisted = true;

        for _ in 0..count {
            if rest.len() < 2 {
                return Err(StoreError::Corrupt(
                    "erasure_gate.bin truncated key length".to_string(),
                ));
            }
            let key_len = u16::from_le_bytes(rest[..2].try_into().unwrap()) as usize;
            rest = &rest[2..];
            if rest.len() < key_len + 30 {
                return Err(StoreError::Corrupt(
                    "erasure_gate.bin truncated entry".to_string(),
                ));
            }
            let key_id = rest[..key_len].to_vec();
            rest = &rest[key_len..];
            let at_part = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let at_lsn = u64::from_le_bytes(rest[4..12].try_into().unwrap());
            let phase_tag = rest[12];
            let durable_at = u64::from_le_bytes(rest[13..21].try_into().unwrap());
            let destroyed_at = u64::from_le_bytes(rest[21..29].try_into().unwrap());
            let reason_tag = rest[29];
            rest = &rest[30..];

            let reason = match reason_tag {
                0 => DestroyReason::LowWaterPassed,
                1 => DestroyReason::DeadlineElapsed,
                other => {
                    return Err(StoreError::Corrupt(format!(
                        "erasure_gate.bin unknown destroy reason {other}"
                    )));
                }
            };
            let phase = match phase_tag {
                0 => ErasurePhase::AwaitingDurable,
                1 => ErasurePhase::Tombstoned { durable_at },
                2 => ErasurePhase::Destroyed {
                    durable_at,
                    destroyed_at,
                    reason,
                },
                other => {
                    return Err(StoreError::Corrupt(format!(
                        "erasure_gate.bin unknown phase tag {other}"
                    )));
                }
            };
            let at = Position {
                partition: at_part,
                lsn: Lsn(at_lsn),
            };
            if let Some(ks) = &self.key_store {
                match phase {
                    ErasurePhase::AwaitingDurable => {}
                    ErasurePhase::Tombstoned { .. } => {
                        let _ = ks.tombstone_scope(&key_id, at);
                    }
                    ErasurePhase::Destroyed { reason, .. } => {
                        let _ = ks.destroy_scope(&key_id, at, map_reason(reason));
                    }
                }
            }
            if matches!(phase, ErasurePhase::Destroyed { .. }) {
                self.max_destroyed_lsn = self.max_destroyed_lsn.max(at.lsn);
            }
            self.max_erasure_lsn.fetch_max(at_lsn, Ordering::AcqRel);
            self.gate
                .restore_entry(ErasureEntry { key_id, at, phase })
                .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        }
        if !rest.is_empty() {
            return Err(StoreError::Corrupt(
                "erasure_gate.bin trailing bytes".to_string(),
            ));
        }
        Ok(())
    }

    fn persist(&mut self, clock: &dyn Clock) -> io::Result<()> {
        let Some(dir) = &self.meta_dir else {
            return Ok(());
        };
        if !self.persisted && self.gate.is_empty() {
            return Ok(());
        }
        let entries: Vec<&ErasureEntry> = self.gate.entries().collect();
        let count = u32::try_from(entries.len())
            .map_err(|_| io::Error::other("too many erasure gate entries"))?;
        let mut out = Vec::with_capacity(60 + entries.len() * 48);
        out.extend_from_slice(GATE_MAGIC);
        out.extend_from_slice(&self.partition.to_le_bytes());
        out.extend_from_slice(&self.gate_now(clock).to_le_bytes());
        out.extend_from_slice(&clock.wall().0.to_le_bytes());
        out.extend_from_slice(&self.max_scanned_lsn.0.to_le_bytes());
        out.extend_from_slice(&self.max_erasure_lsn.load(Ordering::Acquire).to_le_bytes());
        out.extend_from_slice(&self.max_destroyed_lsn.0.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for entry in entries {
            let key_len = u16::try_from(entry.key_id.len())
                .map_err(|_| io::Error::other("erasure key length exceeds u16::MAX"))?;
            out.extend_from_slice(&key_len.to_le_bytes());
            out.extend_from_slice(&entry.key_id);
            out.extend_from_slice(&entry.at.partition.to_le_bytes());
            out.extend_from_slice(&entry.at.lsn.0.to_le_bytes());
            let (phase_tag, durable_at, destroyed_at, reason_tag) = match entry.phase {
                ErasurePhase::AwaitingDurable => (0u8, 0u64, 0u64, 0u8),
                ErasurePhase::Tombstoned { durable_at } => (1u8, durable_at, 0u64, 0u8),
                ErasurePhase::Destroyed {
                    durable_at,
                    destroyed_at,
                    reason,
                } => {
                    let r = match reason {
                        DestroyReason::LowWaterPassed => 0u8,
                        DestroyReason::DeadlineElapsed => 1u8,
                    };
                    (2u8, durable_at, destroyed_at, r)
                }
            };
            out.push(phase_tag);
            out.extend_from_slice(&durable_at.to_le_bytes());
            out.extend_from_slice(&destroyed_at.to_le_bytes());
            out.push(reason_tag);
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());

        if dir.exists(ERASURE_GATE_TMP)? {
            dir.remove(ERASURE_GATE_TMP)?;
        }
        let mut file = dir.create(ERASURE_GATE_TMP)?;
        file.write_at(0, &out)?;
        file.sync()?;
        drop(file);
        dir.rename(ERASURE_GATE_TMP, ERASURE_GATE_FILE)?;
        dir.sync()?;
        self.persisted = true;
        Ok(())
    }
}
