//! Per-[`NamespaceId`] Deficit Round-Robin (DRR) scheduling for partition MPSC
//! intake rings.
//!
//! [`PartitionDrr`] wraps [`DrrScheduler`] with zero-allocation tenant-to-namespace
//! classification ([`namespace_for_tenant`]), MPSC draining helpers, and fair-queuing
//! counters. When [`RuntimeConfig::drr`](crate::RuntimeConfig::drr) is enabled,
//! each partition drains batches from its inbound MPSC ring into `PartitionDrr`
//! and dispatches commands in DRR order so a flooding namespace cannot monopolize
//! partition ticks while quiet namespaces retain bounded latency.

use zr_base::{
    DrrConfig, DrrPushError, DrrScheduler, DrrTableFull, NamespaceId, TaggedCommand, mpsc,
};
use zr_core::App;

use crate::request::Request;

/// Zero-allocation deterministic mapping from a request's tenant byte slice to
/// a 128-bit [`NamespaceId`].
///
/// - Empty slices map to [`NamespaceId::DEFAULT`].
/// - 16-byte slices decode directly as big-endian [`NamespaceId`] bytes.
/// - 32-byte ASCII hexadecimal slices parse directly into the corresponding
///   [`NamespaceId`].
/// - Any other tenant string is deterministically mixed into a non-zero 128-bit
///   identifier without heap allocation.
pub fn namespace_for_tenant(tenant: &[u8]) -> NamespaceId {
    if tenant.is_empty() {
        return NamespaceId::DEFAULT;
    }
    if tenant.len() == NamespaceId::ENCODED_LEN {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(tenant);
        return NamespaceId::from_be_bytes(bytes);
    }
    if tenant.len() == 32
        && let Some(parsed) = parse_hex_u128(tenant)
    {
        return NamespaceId::new(parsed);
    }
    let mut hi: u64 = 0xcbf2_9ce4_8422_2325;
    let mut lo: u64 = 0x1000_0000_01b3_9e37;
    for &b in tenant {
        hi ^= u64::from(b);
        hi = hi.wrapping_mul(0x0000_0100_0000_01b3);
        lo = lo.wrapping_add(u64::from(b).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        lo = lo.rotate_left(13) ^ hi;
    }
    // Final avalanche.
    hi = (hi ^ (hi >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hi = (hi ^ (hi >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hi ^= hi >> 31;
    lo = (lo ^ (lo >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    lo = (lo ^ (lo >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    lo ^= lo >> 31;
    let raw = (u128::from(hi) << 64) | u128::from(lo);
    NamespaceId::new(if raw == 0 { 1 } else { raw })
}

#[inline]
fn parse_hex_u128(bytes: &[u8]) -> Option<u128> {
    if bytes.len() != 32 {
        return None;
    }
    let mut acc = 0u128;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        acc = (acc << 4) | u128::from(nibble);
    }
    Some(acc)
}

/// Extracts the owning [`NamespaceId`] for a partition [`Request`] without
/// allocating.
#[inline]
pub(crate) fn request_namespace<A: App>(request: &Request<A>) -> NamespaceId {
    match request {
        Request::Command { tenant, meta, .. } => meta
            .causal_namespace()
            .unwrap_or_else(|| namespace_for_tenant(tenant)),
        Request::Query { tenant, .. } => namespace_for_tenant(tenant),
        Request::Subscribe {
            caller: Some(caller),
            ..
        } => namespace_for_tenant(caller),
        Request::Signal { .. }
        | Request::Subscribe { caller: None, .. }
        | Request::Unsubscribe { .. }
        | Request::WaitDurable { .. }
        | Request::Boundaries { .. }
        | Request::Drop { .. } => NamespaceId::DEFAULT,
    }
}

/// Counters recorded by [`PartitionDrr`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrrStats {
    /// Total commands admitted into per-namespace DRR queues.
    pub admitted: u64,
    /// Total commands dispatched out of DRR queues in fair order.
    pub dispatched: u64,
    /// Total commands rejected because their namespace reached `per_namespace_cap`.
    pub rejected_namespace_full: u64,
    /// Total commands rejected because the namespace table or shared item slab
    /// was full.
    pub rejected_table_full: u64,
}

/// Partition-side Deficit Round-Robin fair queuing driver over a pre-allocated
/// [`DrrScheduler`].
#[derive(Debug)]
pub struct PartitionDrr<T> {
    scheduler: DrrScheduler<T>,
    stats: DrrStats,
}

impl<T> PartitionDrr<T> {
    /// Creates a new partition DRR driver with full per-namespace capacity
    /// (`max_namespaces * per_namespace_cap`).
    pub fn new(config: DrrConfig) -> Self {
        Self {
            scheduler: DrrScheduler::new(config),
            stats: DrrStats::default(),
        }
    }

    /// Creates a new partition DRR driver with an explicit shared `item_capacity`
    /// bound matching the partition's queue budget.
    pub fn with_item_capacity(config: DrrConfig, item_capacity: usize) -> Self {
        Self {
            scheduler: DrrScheduler::with_item_capacity(config, item_capacity),
            stats: DrrStats::default(),
        }
    }

    /// Sets a per-namespace quantum override (`quantum` is clamped to at least `1`).
    pub fn set_quantum(
        &mut self,
        namespace_id: NamespaceId,
        quantum: u32,
    ) -> Result<(), DrrTableFull> {
        self.scheduler.set_quantum(namespace_id, quantum)
    }

    /// Clears a per-namespace quantum override.
    pub fn clear_quantum(&mut self, namespace_id: NamespaceId) {
        self.scheduler.clear_quantum(namespace_id);
    }

    /// Admits a single [`TaggedCommand`] into its namespace queue, updating
    /// backpressure counters on refusal.
    pub fn push(&mut self, cmd: TaggedCommand<T>) -> Result<(), DrrPushError<T>> {
        match self.scheduler.push(cmd) {
            Ok(()) => {
                self.stats.admitted += 1;
                Ok(())
            }
            Err(err) => {
                match &err {
                    DrrPushError::NamespaceFull(_) => self.stats.rejected_namespace_full += 1,
                    DrrPushError::TableFull(_) => self.stats.rejected_table_full += 1,
                }
                Err(err)
            }
        }
    }

    /// Dequeues the next command according to DRR fairness.
    pub fn pop(&mut self) -> Option<TaggedCommand<T>> {
        let cmd = self.scheduler.pop()?;
        self.stats.dispatched += 1;
        Some(cmd)
    }

    /// Pulls up to `max_pull` [`TaggedCommand`] items from an MPSC ring into the
    /// DRR scheduler, routing any backpressured items to `on_reject`. Returns the
    /// number of items popped from `rx` (admitted + rejected).
    pub fn drain_mpsc(
        &mut self,
        rx: &mut mpsc::Receiver<TaggedCommand<T>>,
        max_pull: usize,
        mut on_reject: impl FnMut(DrrPushError<T>),
    ) -> usize {
        let mut pulled = 0usize;
        while pulled < max_pull {
            let Some(cmd) = rx.pop() else {
                break;
            };
            pulled += 1;
            if let Err(err) = self.push(cmd) {
                on_reject(err);
            }
        }
        pulled
    }

    /// Dispatches up to `max_items` commands in DRR order while `can_accept`
    /// returns `true`. Returns the number of commands dispatched.
    pub fn dispatch_while(
        &mut self,
        max_items: usize,
        mut can_accept: impl FnMut() -> bool,
        mut on_dispatch: impl FnMut(TaggedCommand<T>),
    ) -> usize {
        let mut count = 0usize;
        while count < max_items && can_accept() {
            let Some(cmd) = self.pop() else {
                break;
            };
            on_dispatch(cmd);
            count += 1;
        }
        count
    }

    /// Drains all queued commands unconditionally (used during shutdown/panic).
    pub fn drain_all(&mut self, each: impl FnMut(TaggedCommand<T>)) {
        self.scheduler.drain_all(each);
    }

    /// Total queued items waiting across all namespaces.
    #[inline]
    pub const fn len(&self) -> usize {
        self.scheduler.len()
    }

    /// Returns `true` when no items are waiting in any namespace queue.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.scheduler.is_empty()
    }

    /// Number of namespaces with at least one queued item.
    #[inline]
    pub const fn active_namespaces(&self) -> usize {
        self.scheduler.active_namespaces()
    }

    /// Number of items currently queued for `namespace_id`.
    pub fn namespace_len(&self, namespace_id: NamespaceId) -> usize {
        self.scheduler.namespace_len(namespace_id)
    }

    /// Current cumulative DRR counters.
    #[inline]
    pub const fn stats(&self) -> DrrStats {
        self.stats
    }

    /// Read-only access to the underlying [`DrrScheduler`].
    #[inline]
    pub const fn scheduler(&self) -> &DrrScheduler<T> {
        &self.scheduler
    }

    /// Mutable access to the underlying [`DrrScheduler`].
    #[inline]
    pub fn scheduler_mut(&mut self) -> &mut DrrScheduler<T> {
        &mut self.scheduler
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_mapping_handles_empty_raw_hex_and_names() {
        assert_eq!(namespace_for_tenant(b""), NamespaceId::DEFAULT);
        let ns = NamespaceId::new(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
        assert_eq!(namespace_for_tenant(&ns.to_be_bytes()), ns);
        assert_eq!(namespace_for_tenant(ns.to_string().as_bytes()), ns);

        let a = namespace_for_tenant(b"tenant-alpha");
        let b = namespace_for_tenant(b"tenant-beta");
        assert_ne!(a, NamespaceId::DEFAULT);
        assert_ne!(b, NamespaceId::DEFAULT);
        assert_ne!(a, b);
        assert_eq!(namespace_for_tenant(b"tenant-alpha"), a);
    }

    #[cfg(not(loom))]
    #[test]
    fn partition_drr_drains_mpsc_and_dispatches_fairly() {
        let (tx, mut rx) = zr_base::tagged_channel::<u32>(64);
        let noisy = NamespaceId::new(1);
        let quiet = NamespaceId::new(2);
        for i in 0..20 {
            tx.push(TaggedCommand::new(noisy, i)).unwrap();
        }
        tx.push(TaggedCommand::new(quiet, 999)).unwrap();

        let mut drr = PartitionDrr::new(DrrConfig {
            default_quantum: 2,
            max_namespaces: 8,
            per_namespace_cap: 32,
        });
        let mut rejected = 0usize;
        let pulled = drr.drain_mpsc(&mut rx, 64, |_| rejected += 1);
        assert_eq!(pulled, 21);
        assert_eq!(rejected, 0);

        let mut served = Vec::new();
        drr.dispatch_while(4, || true, |cmd| served.push((cmd.namespace_id, cmd.item)));
        // Noisy gets 2 (quantum = 2), then quiet gets its item immediately on slot 3!
        assert_eq!(served[0], (noisy, 0));
        assert_eq!(served[1], (noisy, 1));
        assert_eq!(served[2], (quiet, 999));
        assert_eq!(served[3], (noisy, 2));
        assert_eq!(drr.stats().admitted, 21);
        assert_eq!(drr.stats().dispatched, 4);
    }
}
