//! Zero-allocation Deficit Round-Robin (DRR) fair queuing per [`NamespaceId`].
//!
//! [`DrrScheduler`] multiplexes incoming [`TaggedCommand`] items across active
//! namespaces using Shreedhar-Varghese Deficit Round-Robin scheduling. All
//! backing storage — namespace slot slab, open-addressing hash index, active
//! round-robin ring, and item slot slab — is pre-allocated up front so
//! steady-state [`push`](DrrScheduler::push), [`pop`](DrrScheduler::pop), and
//! [`set_quantum`](DrrScheduler::set_quantum) perform O(1) amortized work with
//! zero heap allocations on the hot path. When every active head exceeds its
//! namespace deficit after a full pass of the active ring, [`pop`](DrrScheduler::pop)
//! fast-forwards deficits across all active namespaces so every call finishes
//! in O(`active_len`) worst-case work (`<= 2 * active_len + 1` loop iterations)
//! with no stall regardless of `cost / quantum`.

use std::fmt;

use crate::id::NamespaceId;
use crate::mpsc;

/// Sentinel index for empty intrusive list links and unoccupied hash slots.
const NONE: u32 = u32::MAX;

/// A command or message tagged with its owning [`NamespaceId`] and DRR cost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedCommand<T> {
    /// Owning namespace used for Deficit Round-Robin fair queuing.
    pub namespace_id: NamespaceId,
    /// Scheduling cost charged against the namespace's deficit counter.
    /// Values of `0` are treated as `1` by [`DrrScheduler`] to prevent
    /// starvation.
    pub cost: u32,
    /// Wrapped command or payload.
    pub item: T,
}

impl<T> TaggedCommand<T> {
    /// Tags `item` with `namespace_id` and unit scheduling cost (`1`).
    #[inline]
    pub const fn new(namespace_id: NamespaceId, item: T) -> Self {
        Self {
            namespace_id,
            cost: 1,
            item,
        }
    }

    /// Tags `item` with `namespace_id` and an explicit scheduling `cost`.
    #[inline]
    pub const fn with_cost(namespace_id: NamespaceId, cost: u32, item: T) -> Self {
        Self {
            namespace_id,
            cost,
            item,
        }
    }

    /// Consumes the wrapper and returns the inner payload.
    #[inline]
    pub fn into_item(self) -> T {
        self.item
    }

    /// Transforms the inner payload while preserving `namespace_id` and `cost`.
    #[inline]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> TaggedCommand<U> {
        TaggedCommand {
            namespace_id: self.namespace_id,
            cost: self.cost,
            item: f(self.item),
        }
    }
}

/// Alias of [`TaggedCommand`] for tagging items sent across an [`mpsc`] ring
/// with their owning [`NamespaceId`].
pub type NamespaceTagged<T> = TaggedCommand<T>;

/// Creates a bounded [`mpsc`] channel carrying [`NamespaceTagged`] items.
pub fn tagged_channel<T>(
    capacity: usize,
) -> (
    mpsc::Sender<NamespaceTagged<T>>,
    mpsc::Receiver<NamespaceTagged<T>>,
) {
    mpsc::channel(capacity)
}

/// Configuration for [`DrrScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrConfig {
    /// Default scheduling credit granted to each active namespace per round
    /// (clamped to at least `1`).
    pub default_quantum: u32,
    /// Maximum number of distinct namespaces tracked concurrently (active queues
    /// plus idle namespaces carrying a custom quantum override).
    pub max_namespaces: usize,
    /// Maximum queued items permitted for a single namespace before
    /// [`DrrScheduler::push`] returns [`DrrPushError::NamespaceFull`].
    pub per_namespace_cap: usize,
}

impl Default for DrrConfig {
    fn default() -> Self {
        Self {
            default_quantum: 4,
            max_namespaces: 256,
            per_namespace_cap: 256,
        }
    }
}

impl DrrConfig {
    /// Validates that every configured bound is non-zero and fits within slab
    /// index limits.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.default_quantum == 0 {
            return Err("drr default_quantum must be at least 1");
        }
        if self.max_namespaces == 0 {
            return Err("drr max_namespaces must be at least 1");
        }
        if self.per_namespace_cap == 0 {
            return Err("drr per_namespace_cap must be at least 1");
        }
        if self.max_namespaces >= NONE as usize {
            return Err("drr max_namespaces exceeds u32::MAX - 1");
        }
        Ok(())
    }
}

/// Backpressure error returned by [`DrrScheduler::push`], handing the rejected
/// [`TaggedCommand`] back to the caller without dropping it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrrPushError<T> {
    /// The target namespace already holds `per_namespace_cap` queued items.
    NamespaceFull(TaggedCommand<T>),
    /// Either the namespace table (`max_namespaces`) or the pre-allocated item
    /// pool is at capacity.
    TableFull(TaggedCommand<T>),
}

impl<T> DrrPushError<T> {
    /// Extracts the rejected [`TaggedCommand`].
    #[inline]
    pub fn into_inner(self) -> TaggedCommand<T> {
        match self {
            DrrPushError::NamespaceFull(cmd) | DrrPushError::TableFull(cmd) => cmd,
        }
    }

    /// Extracts the inner payload `T` from the rejected command.
    #[inline]
    pub fn into_item(self) -> T {
        self.into_inner().item
    }

    /// Returns `true` when backpressure came from the namespace's own cap.
    #[inline]
    pub const fn is_namespace_full(&self) -> bool {
        matches!(self, DrrPushError::NamespaceFull(_))
    }

    /// Returns `true` when backpressure came from the namespace table or shared
    /// item slab reaching capacity.
    #[inline]
    pub const fn is_table_full(&self) -> bool {
        matches!(self, DrrPushError::TableFull(_))
    }
}

impl<T> fmt::Display for DrrPushError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DrrPushError::NamespaceFull(_) => {
                f.write_str("namespace DRR queue reached per_namespace_cap")
            }
            DrrPushError::TableFull(_) => {
                f.write_str("DRR scheduler namespace table or item slab is full")
            }
        }
    }
}

impl<T: fmt::Debug> std::error::Error for DrrPushError<T> {}

/// Error returned by [`DrrScheduler::set_quantum`] when the namespace table is
/// full and cannot register a new override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrTableFull;

impl fmt::Display for DrrTableFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DRR scheduler namespace table is full")
    }
}

impl std::error::Error for DrrTableFull {}

/// One pre-allocated slot in the intrusive per-namespace FIFO queue.
struct ItemSlot<T> {
    item: Option<TaggedCommand<T>>,
    next: u32,
}

/// One pre-allocated namespace descriptor in [`DrrScheduler`].
#[derive(Clone, Copy, Debug)]
struct NsSlot {
    in_use: bool,
    namespace_id: NamespaceId,
    quantum: u32,
    has_custom_quantum: bool,
    deficit: u64,
    active: bool,
    queued: usize,
    head: u32,
    tail: u32,
    next_free: u32,
}

impl NsSlot {
    const fn empty(next_free: u32) -> Self {
        Self {
            in_use: false,
            namespace_id: NamespaceId::ZERO,
            quantum: 1,
            has_custom_quantum: false,
            deficit: 0,
            active: false,
            queued: 0,
            head: NONE,
            tail: NONE,
            next_free,
        }
    }
}

/// Zero-allocation Deficit Round-Robin scheduler keyed by [`NamespaceId`].
///
/// Each active namespace owns an intrusive FIFO queue backed by a fixed slab of
/// item slots and circulates through a pre-allocated active ring. Once
/// constructed, [`push`](Self::push), [`pop`](Self::pop),
/// [`set_quantum`](Self::set_quantum), [`clear_quantum`](Self::clear_quantum),
/// and [`drain_all`](Self::drain_all) never allocate on the heap.
pub struct DrrScheduler<T> {
    config: DrrConfig,
    /// Open-addressing linear-probing hash table (`NamespaceId -> ns_slots idx`),
    /// always a power of two with load factor `<= 0.5` and backward-shift delete.
    hash_table: Box<[u32]>,
    hash_mask: usize,
    /// Fixed-capacity slab of namespace descriptors.
    ns_slots: Vec<NsSlot>,
    ns_free_head: u32,
    tracked_ns: usize,
    /// Fixed-capacity circular ring of currently active `ns_slots` indices.
    active_ring: Box<[u32]>,
    active_head: usize,
    active_len: usize,
    /// Whether the namespace at `active_ring[active_head]` has already received
    /// its quantum credit for the current round.
    current_credited: bool,
    /// Fixed-capacity slab of queued items linked into per-namespace FIFOs.
    item_slots: Vec<ItemSlot<T>>,
    item_free_head: u32,
    total_queued: usize,
}

impl<T> fmt::Debug for DrrScheduler<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DrrScheduler")
            .field("config", &self.config)
            .field("tracked_namespaces", &self.tracked_ns)
            .field("active_namespaces", &self.active_len)
            .field("total_queued", &self.total_queued)
            .field("item_capacity", &self.item_slots.len())
            .finish()
    }
}

impl<T> DrrScheduler<T> {
    /// Creates a new scheduler pre-allocating `max_namespaces * per_namespace_cap`
    /// item slots so any push within both bounds succeeds without allocation.
    pub fn new(config: DrrConfig) -> Self {
        let item_capacity = config
            .max_namespaces
            .saturating_mul(config.per_namespace_cap);
        Self::with_item_capacity(config, item_capacity)
    }

    /// Creates a new scheduler with an explicit shared `item_capacity` slab size.
    ///
    /// Useful when `max_namespaces * per_namespace_cap` exceeds the partition's
    /// total queue budget: each namespace is still capped at `per_namespace_cap`
    /// and total queued items across all namespaces are bounded by
    /// `item_capacity`.
    pub fn with_item_capacity(mut config: DrrConfig, item_capacity: usize) -> Self {
        config.default_quantum = config.default_quantum.max(1);
        let max_ns = config.max_namespaces.min(NONE as usize - 1);
        config.max_namespaces = max_ns;
        let item_cap = item_capacity.min(NONE as usize - 1);

        let table_len = max_ns.saturating_mul(2).max(4).next_power_of_two();
        let hash_table = vec![NONE; table_len].into_boxed_slice();
        let hash_mask = table_len - 1;

        let mut ns_slots = Vec::with_capacity(max_ns);
        for i in 0..max_ns {
            let next_free = if i + 1 < max_ns { (i + 1) as u32 } else { NONE };
            ns_slots.push(NsSlot::empty(next_free));
        }
        let ns_free_head = if max_ns > 0 { 0 } else { NONE };

        let active_ring = vec![NONE; max_ns.max(1)].into_boxed_slice();

        let mut item_slots = Vec::with_capacity(item_cap);
        for i in 0..item_cap {
            let next = if i + 1 < item_cap {
                (i + 1) as u32
            } else {
                NONE
            };
            item_slots.push(ItemSlot { item: None, next });
        }
        let item_free_head = if item_cap > 0 { 0 } else { NONE };

        Self {
            config,
            hash_table,
            hash_mask,
            ns_slots,
            ns_free_head,
            tracked_ns: 0,
            active_ring,
            active_head: 0,
            active_len: 0,
            current_credited: false,
            item_slots,
            item_free_head,
            total_queued: 0,
        }
    }

    /// Returns the effective scheduler configuration.
    #[inline]
    pub const fn config(&self) -> DrrConfig {
        self.config
    }

    /// Total number of queued items across all namespaces.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_queued
    }

    /// Returns `true` when no items are queued in any namespace.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_queued == 0
    }

    /// Total pre-allocated item capacity across all namespaces.
    #[inline]
    pub fn item_capacity(&self) -> usize {
        self.item_slots.len()
    }

    /// Number of namespaces that currently have at least one queued item.
    #[inline]
    pub const fn active_namespaces(&self) -> usize {
        self.active_len
    }

    /// Number of namespaces currently occupying slots in the namespace table
    /// (active queues plus idle namespaces with custom quantum overrides).
    #[inline]
    pub const fn tracked_namespaces(&self) -> usize {
        self.tracked_ns
    }

    /// Number of items currently queued for `namespace_id`.
    pub fn namespace_len(&self, namespace_id: NamespaceId) -> usize {
        match self.find_ns_probe(namespace_id) {
            Ok((_, ns_idx)) => self.ns_slots[ns_idx as usize].queued,
            Err(_) => 0,
        }
    }

    /// Effective scheduling quantum for `namespace_id`.
    pub fn quantum(&self, namespace_id: NamespaceId) -> u32 {
        match self.find_ns_probe(namespace_id) {
            Ok((_, ns_idx)) => self.ns_slots[ns_idx as usize].quantum,
            Err(_) => self.config.default_quantum,
        }
    }

    /// Sets a per-namespace quantum override (`quantum` is clamped to at least
    /// `1`). The override is retained even while the namespace queue is empty,
    /// until cleared via [`clear_quantum`](Self::clear_quantum).
    pub fn set_quantum(
        &mut self,
        namespace_id: NamespaceId,
        quantum: u32,
    ) -> Result<(), DrrTableFull> {
        let quantum = quantum.max(1);
        match self.find_ns_probe(namespace_id) {
            Ok((_, ns_idx)) => {
                let ns = &mut self.ns_slots[ns_idx as usize];
                ns.quantum = quantum;
                ns.has_custom_quantum = true;
                Ok(())
            }
            Err(empty_pos) => {
                let ns_idx = self.alloc_ns_slot().ok_or(DrrTableFull)?;
                let ns = &mut self.ns_slots[ns_idx as usize];
                ns.in_use = true;
                ns.namespace_id = namespace_id;
                ns.quantum = quantum;
                ns.has_custom_quantum = true;
                ns.deficit = 0;
                ns.active = false;
                ns.queued = 0;
                ns.head = NONE;
                ns.tail = NONE;
                self.hash_table[empty_pos] = ns_idx;
                self.tracked_ns += 1;
                Ok(())
            }
        }
    }

    /// Removes any custom quantum override for `namespace_id`, returning it to
    /// `default_quantum` and reclaiming its table slot if it is idle.
    pub fn clear_quantum(&mut self, namespace_id: NamespaceId) {
        if let Ok((_, ns_idx)) = self.find_ns_probe(namespace_id) {
            let ns = &mut self.ns_slots[ns_idx as usize];
            ns.quantum = self.config.default_quantum;
            ns.has_custom_quantum = false;
            self.maybe_reclaim_ns(ns_idx as usize);
        }
    }

    /// Returns the [`NamespaceId`] currently at the head of the active ring, if
    /// any.
    #[inline]
    pub fn peek_namespace(&self) -> Option<NamespaceId> {
        let ns_idx = self.front_active()? as usize;
        Some(self.ns_slots[ns_idx].namespace_id)
    }

    /// Enqueues a [`TaggedCommand`] into its namespace's FIFO queue in O(1)
    /// time with zero heap allocations.
    pub fn push(&mut self, cmd: TaggedCommand<T>) -> Result<(), DrrPushError<T>> {
        if self.config.per_namespace_cap == 0 {
            return Err(DrrPushError::NamespaceFull(cmd));
        }

        let ns_idx = match self.find_ns_probe(cmd.namespace_id) {
            Ok((_, idx)) => {
                if self.ns_slots[idx as usize].queued >= self.config.per_namespace_cap {
                    return Err(DrrPushError::NamespaceFull(cmd));
                }
                if self.item_free_head == NONE {
                    return Err(DrrPushError::TableFull(cmd));
                }
                idx
            }
            Err(empty_pos) => {
                if self.ns_free_head == NONE || self.item_free_head == NONE {
                    return Err(DrrPushError::TableFull(cmd));
                }
                let idx = self.alloc_ns_slot().expect("checked non-empty above");
                let ns = &mut self.ns_slots[idx as usize];
                ns.in_use = true;
                ns.namespace_id = cmd.namespace_id;
                ns.quantum = self.config.default_quantum;
                ns.has_custom_quantum = false;
                ns.deficit = 0;
                ns.active = false;
                ns.queued = 0;
                ns.head = NONE;
                ns.tail = NONE;
                self.hash_table[empty_pos] = idx;
                self.tracked_ns += 1;
                idx
            }
        };

        let slot_idx = self.alloc_item_slot().expect("checked non-empty above");
        self.item_slots[slot_idx as usize] = ItemSlot {
            item: Some(cmd),
            next: NONE,
        };

        let prev_tail = self.ns_slots[ns_idx as usize].tail;
        if prev_tail == NONE {
            self.ns_slots[ns_idx as usize].head = slot_idx;
        } else {
            self.item_slots[prev_tail as usize].next = slot_idx;
        }
        let ns = &mut self.ns_slots[ns_idx as usize];
        ns.tail = slot_idx;
        ns.queued += 1;
        self.total_queued += 1;

        if !ns.active {
            ns.active = true;
            self.push_active(ns_idx);
        }
        Ok(())
    }

    /// Dequeues the next command according to Deficit Round-Robin fairness with
    /// zero heap allocations.
    ///
    /// Steady-state work is O(1) amortized. When every active namespace's head
    /// exceeds its deficit across a full ring pass, deficits are fast-forwarded
    /// together, bounding every call to O(`active_len`) worst-case work
    /// (`<= 2 * active_len + 1` loop iterations) regardless of `cost / quantum`.
    pub fn pop(&mut self) -> Option<TaggedCommand<T>> {
        self.pop_counting().0
    }

    /// Runs [`Self::pop`] and returns `(command, loop_iterations)`.
    #[inline]
    fn pop_counting(&mut self) -> (Option<TaggedCommand<T>>, usize) {
        let mut unaffordable_streak = 0usize;
        let mut iterations = 0usize;
        loop {
            iterations += 1;
            let Some(ns_idx) = self.front_active() else {
                return (None, iterations);
            };
            let ns_idx = ns_idx as usize;
            let head_slot = self.ns_slots[ns_idx].head;
            if head_slot == NONE {
                self.ns_slots[ns_idx].active = false;
                self.ns_slots[ns_idx].deficit = 0;
                self.pop_active();
                self.current_credited = false;
                self.maybe_reclaim_ns(ns_idx);
                unaffordable_streak = 0;
                continue;
            }

            if !self.current_credited {
                let q = u64::from(self.ns_slots[ns_idx].quantum.max(1));
                self.ns_slots[ns_idx].deficit = self.ns_slots[ns_idx].deficit.saturating_add(q);
                self.current_credited = true;
            }

            let item_cost = u64::from(
                self.item_slots[head_slot as usize]
                    .item
                    .as_ref()
                    .expect("queued slot holds an item")
                    .cost
                    .max(1),
            );

            if item_cost <= self.ns_slots[ns_idx].deficit {
                self.ns_slots[ns_idx].deficit -= item_cost;
                let next = self.item_slots[head_slot as usize].next;
                let cmd = self.item_slots[head_slot as usize]
                    .item
                    .take()
                    .expect("queued slot holds an item");
                self.free_item_slot(head_slot);

                let ns = &mut self.ns_slots[ns_idx];
                ns.head = next;
                if next == NONE {
                    ns.tail = NONE;
                }
                ns.queued -= 1;
                self.total_queued -= 1;

                if ns.queued == 0 {
                    ns.deficit = 0;
                    ns.active = false;
                    self.pop_active();
                    self.current_credited = false;
                    self.maybe_reclaim_ns(ns_idx);
                } else {
                    let next_cost = u64::from(
                        self.item_slots[next as usize]
                            .item
                            .as_ref()
                            .expect("queued slot holds an item")
                            .cost
                            .max(1),
                    );
                    if next_cost > self.ns_slots[ns_idx].deficit {
                        self.pop_active();
                        self.push_active(ns_idx as u32);
                        self.current_credited = false;
                    }
                }
                return (Some(cmd), iterations);
            }
            // Keep accumulated deficit and rotate to the back of the active ring.
            self.pop_active();
            self.push_active(ns_idx as u32);
            self.current_credited = false;
            unaffordable_streak += 1;
            if unaffordable_streak == self.active_len {
                self.fast_forward_active_round();
                unaffordable_streak = 0;
            }
        }
    }

    /// Credits `(min_rounds - 1) * quantum_i` to every active namespace so the
    /// next normal ring traversal credits the final round in exact ring order.
    fn fast_forward_active_round(&mut self) {
        let cap = self.active_ring.len();
        let mut min_rounds = u64::MAX;
        for offset in 0..self.active_len {
            let ring_pos = (self.active_head + offset) % cap;
            let ns_idx = self.active_ring[ring_pos] as usize;
            let ns = &self.ns_slots[ns_idx];
            if ns.head == NONE {
                return;
            }
            let item_cost = u64::from(
                self.item_slots[ns.head as usize]
                    .item
                    .as_ref()
                    .expect("queued slot holds an item")
                    .cost
                    .max(1),
            );
            if item_cost <= ns.deficit {
                return;
            }
            let q = u64::from(ns.quantum.max(1));
            let rounds = (item_cost - ns.deficit).div_ceil(q);
            min_rounds = min_rounds.min(rounds);
        }
        if min_rounds == u64::MAX || min_rounds <= 1 {
            return;
        }
        let extra = min_rounds - 1;
        for offset in 0..self.active_len {
            let ring_pos = (self.active_head + offset) % cap;
            let ns_idx = self.active_ring[ring_pos] as usize;
            let ns = &mut self.ns_slots[ns_idx];
            let q = u64::from(ns.quantum.max(1));
            ns.deficit = ns.deficit.saturating_add(extra.saturating_mul(q));
        }
    }

    /// Drains every queued command without applying quantum delays, delivering
    /// each to `each`. Used during partition shutdown or panic cleanup so no
    /// caller token is dropped unanswered.
    pub fn drain_all(&mut self, mut each: impl FnMut(TaggedCommand<T>)) {
        self.current_credited = false;
        while let Some(ns_idx) = self.pop_active() {
            let idx = ns_idx as usize;
            self.ns_slots[idx].active = false;
            self.ns_slots[idx].deficit = 0;
            while self.ns_slots[idx].head != NONE {
                let slot = self.ns_slots[idx].head;
                let next = self.item_slots[slot as usize].next;
                let cmd = self.item_slots[slot as usize]
                    .item
                    .take()
                    .expect("queued slot holds an item");
                self.free_item_slot(slot);
                self.ns_slots[idx].head = next;
                if next == NONE {
                    self.ns_slots[idx].tail = NONE;
                }
                self.ns_slots[idx].queued -= 1;
                self.total_queued -= 1;
                each(cmd);
            }
            self.maybe_reclaim_ns(idx);
        }
    }

    /// Drops every queued command while preserving custom quantum overrides.
    pub fn clear(&mut self) {
        self.drain_all(drop);
    }

    #[inline]
    fn hash_ns(ns: NamespaceId, mask: usize) -> usize {
        let raw = ns.get();
        let lo = raw as u64;
        let hi = (raw >> 64) as u64;
        let mut x = lo ^ hi.rotate_left(31) ^ 0x9e37_79b9_7f4a_7c15;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        (x as usize) & mask
    }

    #[inline]
    fn find_ns_probe(&self, namespace_id: NamespaceId) -> Result<(usize, u32), usize> {
        let mut pos = Self::hash_ns(namespace_id, self.hash_mask);
        loop {
            let entry = self.hash_table[pos];
            if entry == NONE {
                return Err(pos);
            }
            if self.ns_slots[entry as usize].namespace_id == namespace_id {
                return Ok((pos, entry));
            }
            pos = (pos + 1) & self.hash_mask;
        }
    }

    fn maybe_reclaim_ns(&mut self, ns_idx: usize) {
        let ns = self.ns_slots[ns_idx];
        if !ns.in_use || ns.queued > 0 || ns.active || ns.has_custom_quantum {
            return;
        }
        let Ok((pos, found_idx)) = self.find_ns_probe(ns.namespace_id) else {
            return;
        };
        debug_assert_eq!(found_idx as usize, ns_idx);
        self.delete_hash_at(pos);
        self.ns_slots[ns_idx].in_use = false;
        self.ns_slots[ns_idx].next_free = self.ns_free_head;
        self.ns_free_head = ns_idx as u32;
        self.tracked_ns -= 1;
    }

    /// Knuth Algorithm R backward-shift deletion keeping open-addressing probe
    /// chains intact with zero tombstones and zero allocations.
    fn delete_hash_at(&mut self, pos: usize) {
        let mask = self.hash_mask;
        let mut hole = pos;
        let mut cur = (pos + 1) & mask;
        loop {
            let entry = self.hash_table[cur];
            if entry == NONE {
                self.hash_table[hole] = NONE;
                break;
            }
            let ideal = Self::hash_ns(self.ns_slots[entry as usize].namespace_id, mask);
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            let dist_cur = cur.wrapping_sub(ideal) & mask;
            if dist_hole < dist_cur {
                self.hash_table[hole] = entry;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }

    #[inline]
    fn alloc_ns_slot(&mut self) -> Option<u32> {
        let idx = self.ns_free_head;
        if idx == NONE {
            return None;
        }
        self.ns_free_head = self.ns_slots[idx as usize].next_free;
        Some(idx)
    }

    #[inline]
    fn alloc_item_slot(&mut self) -> Option<u32> {
        let idx = self.item_free_head;
        if idx == NONE {
            return None;
        }
        self.item_free_head = self.item_slots[idx as usize].next;
        Some(idx)
    }

    #[inline]
    fn free_item_slot(&mut self, idx: u32) {
        self.item_slots[idx as usize].next = self.item_free_head;
        self.item_free_head = idx;
    }

    #[inline]
    fn front_active(&self) -> Option<u32> {
        (self.active_len > 0).then(|| self.active_ring[self.active_head])
    }

    #[inline]
    fn push_active(&mut self, ns_idx: u32) {
        debug_assert!(self.active_len < self.active_ring.len());
        let cap = self.active_ring.len();
        let pos = (self.active_head + self.active_len) % cap;
        self.active_ring[pos] = ns_idx;
        self.active_len += 1;
    }

    #[inline]
    fn pop_active(&mut self) -> Option<u32> {
        if self.active_len == 0 {
            return None;
        }
        let idx = self.active_ring[self.active_head];
        let cap = self.active_ring.len();
        self.active_head = (self.active_head + 1) % cap;
        self.active_len -= 1;
        Some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_fairness_and_weighted_quantum() {
        let cfg = DrrConfig {
            default_quantum: 2,
            max_namespaces: 8,
            per_namespace_cap: 16,
        };
        let mut sched = DrrScheduler::new(cfg);
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);
        sched.set_quantum(ns_b, 4).unwrap();

        for i in 0..8u32 {
            sched.push(TaggedCommand::new(ns_a, i)).unwrap();
            sched.push(TaggedCommand::new(ns_b, 100 + i)).unwrap();
        }
        assert_eq!(sched.len(), 16);
        assert_eq!(sched.active_namespaces(), 2);

        let mut order = Vec::new();
        while let Some(cmd) = sched.pop() {
            order.push((cmd.namespace_id.get(), cmd.item));
        }
        // Round 1: A gets 2, B gets 4; Round 2: A gets 2, B gets 4; Round 3+: A finishes 4.
        assert_eq!(
            order,
            vec![
                (1, 0),
                (1, 1),
                (2, 100),
                (2, 101),
                (2, 102),
                (2, 103),
                (1, 2),
                (1, 3),
                (2, 104),
                (2, 105),
                (2, 106),
                (2, 107),
                (1, 4),
                (1, 5),
                (1, 6),
                (1, 7),
            ]
        );
        assert!(sched.is_empty());
        assert_eq!(sched.active_namespaces(), 0);
        // ns_a was reclaimed; ns_b retained its custom quantum override.
        assert_eq!(sched.tracked_namespaces(), 1);
        assert_eq!(sched.quantum(ns_b), 4);
        sched.clear_quantum(ns_b);
        assert_eq!(sched.tracked_namespaces(), 0);
        assert_eq!(sched.quantum(ns_b), 2);
    }

    #[test]
    fn backpressure_returns_typed_errors_and_preserves_items() {
        let cfg = DrrConfig {
            default_quantum: 1,
            max_namespaces: 2,
            per_namespace_cap: 2,
        };
        let mut sched = DrrScheduler::new(cfg);
        let ns1 = NamespaceId::new(10);
        let ns2 = NamespaceId::new(20);
        let ns3 = NamespaceId::new(30);

        sched.push(TaggedCommand::new(ns1, 1u32)).unwrap();
        sched.push(TaggedCommand::new(ns1, 2u32)).unwrap();
        let err = sched.push(TaggedCommand::new(ns1, 3u32)).unwrap_err();
        assert!(err.is_namespace_full());
        assert_eq!(err.into_item(), 3);

        sched.push(TaggedCommand::new(ns2, 4u32)).unwrap();
        let err = sched.push(TaggedCommand::new(ns3, 5u32)).unwrap_err();
        assert!(err.is_table_full());
        assert_eq!(err.into_item(), 5);

        // Drain all preserves every queued item.
        let mut drained = Vec::new();
        sched.drain_all(|c| drained.push(c.item));
        assert_eq!(drained, vec![1, 2, 4]);
        assert!(sched.is_empty());
        assert_eq!(sched.tracked_namespaces(), 0);
    }

    #[test]
    fn variable_costs_and_single_namespace_fast_forward() {
        let cfg = DrrConfig {
            default_quantum: 4,
            max_namespaces: 4,
            per_namespace_cap: 8,
        };
        let mut sched = DrrScheduler::new(cfg);
        let heavy = NamespaceId::new(1);
        let light = NamespaceId::new(2);

        sched
            .push(TaggedCommand::with_cost(heavy, 10, "heavy"))
            .unwrap();
        for i in 0..8 {
            sched
                .push(TaggedCommand::with_cost(
                    light,
                    1,
                    if i < 4 { "l1" } else { "l2" },
                ))
                .unwrap();
        }
        // Round 1: heavy has deficit 4 (< 10), rotates; light serves 4 ("l1").
        // Round 2: heavy has deficit 8 (< 10), rotates; light serves 4 ("l2").
        // Round 3: heavy alone fast-forwards deficit to 12 (>= 10), serves "heavy".
        let mut out = Vec::new();
        while let Some(c) = sched.pop() {
            out.push(c.item);
        }
        assert_eq!(
            out,
            vec!["l1", "l1", "l1", "l1", "l2", "l2", "l2", "l2", "heavy"]
        );

        // Single huge cost item does not spin.
        sched
            .push(TaggedCommand::with_cost(heavy, u32::MAX, "giant"))
            .unwrap();
        assert_eq!(sched.pop().unwrap().item, "giant");
    }

    #[test]
    fn namespace_churn_backward_shift_keeps_table_healthy() {
        let cfg = DrrConfig {
            default_quantum: 1,
            max_namespaces: 8,
            per_namespace_cap: 4,
        };
        let mut sched = DrrScheduler::new(cfg);
        for round in 0..500u128 {
            for k in 0..8u128 {
                let ns = NamespaceId::new(round * 16 + k);
                sched.push(TaggedCommand::new(ns, (round, k))).unwrap();
            }
            for _ in 0..8 {
                assert!(sched.pop().is_some());
            }
            assert_eq!(sched.tracked_namespaces(), 0);
            assert!(sched.is_empty());
        }
    }

    #[test]
    fn fast_forwards_two_active_namespaces_with_max_cost_and_bounds_iterations() {
        let cfg = DrrConfig {
            default_quantum: 1,
            max_namespaces: 4,
            per_namespace_cap: 4,
        };
        let mut sched = DrrScheduler::new(cfg);
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);
        sched
            .push(TaggedCommand::with_cost(ns_a, u32::MAX, "a0"))
            .unwrap();
        sched.push(TaggedCommand::with_cost(ns_a, 1, "a1")).unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_b, u32::MAX, "b0"))
            .unwrap();
        sched.push(TaggedCommand::with_cost(ns_b, 1, "b1")).unwrap();

        let active = sched.active_namespaces();
        let (first, iters1) = sched.pop_counting();
        assert_eq!(first.unwrap().item, "a0");
        assert!(iters1 <= 2 * active + 1, "iters1={iters1}, active={active}");
        assert_eq!(
            sched.ns_slots[sched.find_ns_probe(ns_a).unwrap().1 as usize].deficit,
            0
        );
        assert_eq!(
            sched.ns_slots[sched.find_ns_probe(ns_b).unwrap().1 as usize].deficit,
            u64::from(u32::MAX) - 1
        );

        let active = sched.active_namespaces();
        let (second, iters2) = sched.pop_counting();
        assert_eq!(second.unwrap().item, "b0");
        assert!(iters2 <= 2 * active + 1, "iters2={iters2}, active={active}");
        assert_eq!(
            sched.ns_slots[sched.find_ns_probe(ns_b).unwrap().1 as usize].deficit,
            0
        );

        let (third, iters3) = sched.pop_counting();
        assert_eq!(third.unwrap().item, "a1");
        assert!(iters3 <= 2 * 2 + 1);
        let (fourth, iters4) = sched.pop_counting();
        assert_eq!(fourth.unwrap().item, "b1");
        assert!(iters4 <= 3);
    }

    #[test]
    fn fast_forwards_max_namespaces_with_max_cost_in_exact_ring_order() {
        let cfg = DrrConfig::default();
        assert_eq!(cfg.max_namespaces, 256);
        let mut sched = DrrScheduler::new(DrrConfig {
            default_quantum: 1,
            max_namespaces: cfg.max_namespaces,
            per_namespace_cap: 1,
        });
        for i in 0..cfg.max_namespaces {
            sched
                .push(TaggedCommand::with_cost(
                    NamespaceId::new(i as u128 + 1),
                    u32::MAX,
                    i,
                ))
                .unwrap();
        }
        for expected in 0..cfg.max_namespaces {
            let active = sched.active_namespaces();
            let (cmd, iters) = sched.pop_counting();
            assert_eq!(cmd.unwrap().item, expected);
            assert!(
                iters <= 2 * active + 1,
                "expected={expected}, iters={iters}, active={active}"
            );
        }
        assert!(sched.is_empty());
    }

    #[test]
    fn fast_forward_preserves_mixed_large_cost_order_and_residual_deficits() {
        let cfg = DrrConfig {
            default_quantum: 1,
            max_namespaces: 4,
            per_namespace_cap: 2,
        };
        let mut sched = DrrScheduler::new(cfg);
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);
        let ns_c = NamespaceId::new(3);
        sched.set_quantum(ns_a, 1).unwrap();
        sched.set_quantum(ns_b, 3).unwrap();
        sched.set_quantum(ns_c, 2).unwrap();

        // Expected round counts from zero deficit:
        // ns_a: ceil((u32::MAX - 9) / 1)
        // ns_b: ceil(u32::MAX / 3) = 1_431_655_765  (wins first: 1_431_655_765 * 3 == u32::MAX)
        // ns_c: ceil((u32::MAX - 1) / 2) = 2_147_483_647
        // Actually set explicit mixed costs so tie-breaking & residuals are easy to verify:
        let cost_a = u32::MAX - 1;
        let cost_b = u32::MAX;
        let cost_c = u32::MAX - 10;
        let cost_a_tail = 1u32;
        let cost_b_tail = 1u32;
        let cost_c_tail = 1u32;

        // First winner is ns_b at round R = ceil(u32::MAX / 3) = 1_431_655_765:
        //   after round R for ns_a: deficit = R * 1 = 1_431_655_765
        //   after round R for ns_b: deficit = R * 3 - u32::MAX = 0 (since u32::MAX = 3 * 1_431_655_765)
        //   after round R - 1 for ns_c: deficit = (R - 1) * 2 = 2_863_311_528 (not yet visited in round R)
        let r_b = u64::from(cost_b).div_ceil(3);
        assert_eq!(r_b * 3, u64::from(cost_b));
        assert!(r_b * 2 < u64::from(cost_c));
        assert!(r_b < u64::from(cost_a));

        sched
            .push(TaggedCommand::with_cost(ns_a, cost_a, "a0"))
            .unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_a, cost_a_tail, "a1"))
            .unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_b, cost_b, "b0"))
            .unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_b, cost_b_tail, "b1"))
            .unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_c, cost_c, "c0"))
            .unwrap();
        sched
            .push(TaggedCommand::with_cost(ns_c, cost_c_tail, "c1"))
            .unwrap();

        let (first, iters1) = sched.pop_counting();
        assert_eq!(first.unwrap().item, "b0");
        assert!(iters1 <= 2 * 3 + 1, "iters1={iters1}");

        let def = |s: &DrrScheduler<&str>, ns: NamespaceId| {
            s.ns_slots[s.find_ns_probe(ns).unwrap().1 as usize].deficit
        };
        assert_eq!(def(&sched, ns_a), r_b);
        assert_eq!(def(&sched, ns_b), 0);
        assert_eq!(def(&sched, ns_c), (r_b - 1) * 2);

        // Next in ring order is ns_c, which still needs ceil((cost_c - (r_b - 1)*2) / 2) rounds;
        // ns_a needs ceil((cost_a - r_b) / 1) > that, and ns_b has head cost 1 so it pops on its
        // normal visit in round r_b (deficit becomes 3, pays 1, residual 2)!
        let (second, iters2) = sched.pop_counting();
        assert_eq!(second.unwrap().item, "b1");
        assert!(iters2 <= 2 * 3 + 1, "iters2={iters2}");
        assert_eq!(def(&sched, ns_c), r_b * 2);
        assert_eq!(def(&sched, ns_a), r_b + 1);

        // Now only ns_c and ns_a remain in order `[c, a]` with `def_c = r_b * 2`
        // and `def_a = r_b + 1` (`a` is already one round ahead of `c`). When `c`
        // reaches round `r_c`, `a` has received `(r_b + 1) + (r_c - r_b - 1) = r_c`
        // rounds. `c0` leaves residual `r_c * 2 - cost_c == 1`, so `c1` (cost 1)
        // stays at the front and pops on the very next call without crediting `a`.
        let r_c = u64::from(cost_c).div_ceil(2);
        let (third, iters3) = sched.pop_counting();
        assert_eq!(third.unwrap().item, "c0");
        assert!(iters3 <= 2 * 2 + 1, "iters3={iters3}");
        assert_eq!(def(&sched, ns_c), r_c * 2 - u64::from(cost_c));
        assert_eq!(def(&sched, ns_a), r_c);

        let (fourth, iters4) = sched.pop_counting();
        assert_eq!(fourth.unwrap().item, "c1");
        assert!(iters4 <= 2 * 2 + 1, "iters4={iters4}");
        assert_eq!(def(&sched, ns_a), r_c);

        let (fifth, iters5) = sched.pop_counting();
        assert_eq!(fifth.unwrap().item, "a0");
        assert!(iters5 <= 3, "iters5={iters5}");
        let (sixth, iters6) = sched.pop_counting();
        assert_eq!(sixth.unwrap().item, "a1");
        assert!(iters6 <= 3, "iters6={iters6}");
        assert!(sched.is_empty());
    }

    #[cfg(not(loom))]
    #[test]
    fn tagged_mpsc_channel_round_trip() {
        let (tx, mut rx) = tagged_channel::<u64>(8);
        let ns = NamespaceId::new(42);
        tx.push(NamespaceTagged::new(ns, 99)).unwrap();
        let got = rx.pop().unwrap();
        assert_eq!(got.namespace_id, ns);
        assert_eq!(got.cost, 1);
        assert_eq!(got.item, 99);
    }
}
