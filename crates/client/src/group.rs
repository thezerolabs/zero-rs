//! A client of a replication group.

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::BuildHasher;
use std::io;
use std::net::{SocketAddr, TcpStream};
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use zr_core::placement::{
    Address, Entry, MAX_HOPS, MAX_MEMBERS, MAX_PARTITIONS, Member, NodeId, Route, Routes, Target,
    USE_CLIENT, USE_PEER,
};
use zr_core::{
    BlobRef, IdemKey, PartitionId, PartitionRule, Partitioner, PlacementKeyError, Refusal,
    RefusalCode,
};
use zr_gateway::{Kind, Message, Reply, RequestId};
use zr_wire::ClientConfig;

use crate::affine::{DEFAULT_ATTACH_BACKOFF, MAX_ATTACH_BACKOFF};
use crate::{Client, ClientError};

/// How long a [`GroupClient`] waits for a connection to a node, unless
/// [`GroupClient::set_connect_timeout`] says otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum number of placement-key routing exceptions kept by a
/// [`GroupClient`]. Pass `0` to
/// [`GroupClient::set_exception_cache_max_entries`] to disable caching.
pub const DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES: usize = 65_536;

/// Default lifetime of a cached placement-key routing exception after it was
/// last confirmed (10 minutes). Pass [`Duration::ZERO`] to
/// [`GroupClient::set_exception_cache_ttl`] to disable caching.
pub const DEFAULT_EXCEPTION_CACHE_TTL: Duration = Duration::from_secs(600);

/// Maximum number of connections cached for redirect addresses not listed in
/// the initial `nodes` slice.
const MAX_LEARNED: usize = 64;

/// Maximum number of learned `partition -> target` fallback hints kept when a
/// partition has been answered without a node-numbered [`Route`].
const MAX_PARTITION_HINTS: usize = 4096;

/// Maximum number of distinct partitions tracked in [`GroupClient::routes`]
/// when the server has not advertised a bounded partition count.
const MAX_ROUTE_PARTITIONS: usize = 16_384;

/// Maximum number of learned `SocketAddr -> NodeId` reverse mappings kept.
const MAX_KNOWN_NODES: usize = 4096;

/// Maximum number of per-partition attached connections held by a
/// [`GroupClient`]. Partitions beyond this cap fall back to ordinary
/// connections.
const MAX_ATTACHED_PARTITIONS: usize = 4096;

/// Maximum number of `(SocketAddr, PartitionId)` attach-backoff entries kept.
const MAX_ATTACH_BACKOFF_ENTRIES: usize = 4096;

/// Optional client-side transform applied to request keys before computing the
/// owning partition, matching server-side key rewrites such as tenancy
/// prefixes.
type KeyRewrite = Box<dyn Fn(&[u8]) -> Vec<u8> + Send>;

/// One open connection attached to a single partition at its leader node.
struct AttachedConn {
    addr: SocketAddr,
    client: Box<Client>,
    #[cfg(feature = "tls")]
    verified_node: Option<NodeId>,
}

impl AttachedConn {
    fn matches_target(&self, addr: SocketAddr, target: HopTarget, tls_on: bool) -> bool {
        if self.addr != addr {
            return false;
        }
        #[cfg(feature = "tls")]
        if tls_on {
            let want = match target {
                HopTarget::Node(_) => None,
                HopTarget::Learned { node, .. } => node,
            };
            return self.verified_node == want;
        }
        #[cfg(not(feature = "tls"))]
        let _ = (target, tls_on);
        true
    }
}

/// Exponential backoff state after `(addr, partition)` refused `ATTACH` or
/// closed before `ATTACHED`.
struct AttachBackoff {
    since: Instant,
    backoff: Duration,
}

/// Outcome of preparing a per-partition attached connection before sending.
enum AttachReady {
    /// `self.attached[partition]` is open at the target address and ready.
    Attached,
    /// Use the node's ordinary connection (capability absent, attach refused,
    /// backed off, or slot cap reached).
    UseOrdinary,
}

/// Non-client placeholder address used in [`Entry`] when a refusal names a
/// member without a routable client address so [`Routes`] keeps the member
/// list without recording an invalid `USE_CLIENT` address.
const PLACEHOLDER_ADDR: &str = "-";

/// Sentinel for an absent slot or bucket index in [`ExceptionCache`].
const NONE: u32 = u32::MAX;

/// Slot vector length above which a sparse [`ExceptionCache`] compacts itself.
const COMPACT_FLOOR: usize = 64;

/// Hard upper bound keeping open-addressing bucket capacity within `u32` range.
const MAX_CACHE_CAP: usize = 1 << 30;

/// One entry in [`ExceptionCache::slots`].
///
/// Uses `Option<Box<[u8]>>` (niche-optimized fat pointer) and `u32` intrusive
/// LRU links to stay within ~64 bytes plus key bytes per entry including bucket
/// overhead at load factor <= 0.5.
struct CacheSlot {
    key: Option<Box<[u8]>>,
    confirmed_at: Instant,
    hash: u64,
    partition: PartitionId,
    prev: u32,
    next: u32,
}

/// Inserts `slot_idx` (whose key hashed to `hash`) into a power-of-two bucket
/// array guaranteed to contain at least one [`NONE`] bucket.
#[inline]
fn insert_bucket(buckets: &mut [u32], slot_idx: u32, hash: u64) {
    let mask = buckets.len() - 1;
    let mut pos = (hash as usize) & mask;
    for _ in 0..buckets.len() {
        if buckets[pos] == NONE {
            buckets[pos] = slot_idx;
            return;
        }
        pos = (pos + 1) & mask;
    }
}

/// Bounded O(1) LRU + TTL cache mapping placement keys to overriding
/// partitions learned from [`RefusalCode::Moved`].
///
/// Allocates nothing until the first entry is confirmed. Expiry is computed
/// via `Instant::saturating_duration_since`, so arbitrary TTLs (including
/// [`Duration::MAX`]) and non-monotonic instants never panic.
struct ExceptionCache {
    slots: Vec<CacheSlot>,
    buckets: Vec<u32>,
    head: u32,
    tail: u32,
    free_head: u32,
    len: usize,
    max_entries: usize,
    ttl: Duration,
    hasher: RandomState,
}

impl ExceptionCache {
    fn new(max_entries: usize, ttl: Duration) -> ExceptionCache {
        ExceptionCache {
            slots: Vec::new(),
            buckets: Vec::new(),
            head: NONE,
            tail: NONE,
            free_head: NONE,
            len: 0,
            max_entries,
            ttl,
            hasher: RandomState::new(),
        }
    }

    #[inline]
    fn is_disabled(&self) -> bool {
        self.max_entries == 0 || self.ttl.is_zero()
    }

    #[inline]
    fn is_expired(&self, confirmed_at: Instant, now: Instant) -> bool {
        now.saturating_duration_since(confirmed_at) >= self.ttl
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn max_entries(&self) -> usize {
        self.max_entries
    }

    #[inline]
    fn ttl(&self) -> Duration {
        self.ttl
    }

    fn clear(&mut self) {
        self.slots = Vec::new();
        self.buckets = Vec::new();
        self.head = NONE;
        self.tail = NONE;
        self.free_head = NONE;
        self.len = 0;
    }

    fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
        if max_entries == 0 {
            self.clear();
            return;
        }
        let limit = max_entries.min(MAX_CACHE_CAP);
        while self.len > limit {
            if !self.evict_lru() {
                break;
            }
        }
        self.maybe_compact();
    }

    fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
        if ttl.is_zero() {
            self.clear();
        }
    }

    fn retain_below(&mut self, partitions: u32) {
        if self.len == 0 {
            return;
        }
        let mut cur = self.head;
        let mut removed = false;
        while cur != NONE {
            let next = self.slots[cur as usize].next;
            let partition = self.slots[cur as usize].partition;
            let hash = self.slots[cur as usize].hash;
            if partition >= partitions {
                self.remove_slot_by_idx(cur, hash);
                removed = true;
            }
            cur = next;
        }
        if removed {
            self.maybe_compact();
        }
    }

    #[inline]
    fn find_bucket(&self, key: &[u8], hash: u64) -> Option<usize> {
        if self.buckets.is_empty() {
            return None;
        }
        let mask = self.buckets.len() - 1;
        let mut pos = (hash as usize) & mask;
        for _ in 0..self.buckets.len() {
            let idx = self.buckets[pos];
            if idx == NONE {
                return None;
            }
            let slot = &self.slots[idx as usize];
            if slot.hash == hash && slot.key.as_deref() == Some(key) {
                return Some(pos);
            }
            pos = (pos + 1) & mask;
        }
        None
    }

    /// Read-only lookup returning the cached partition if present and unexpired.
    fn peek(&self, key: &[u8], now: Instant) -> Option<PartitionId> {
        if self.is_disabled() || self.len == 0 {
            return None;
        }
        let hash = self.hasher.hash_one(key);
        let pos = self.find_bucket(key, hash)?;
        let slot = &self.slots[self.buckets[pos] as usize];
        if self.is_expired(slot.confirmed_at, now) {
            return None;
        }
        Some(slot.partition)
    }

    /// Looks up `key` at `now`, removing it if expired and promoting it to MRU
    /// when live without extending `confirmed_at`.
    fn get(&mut self, key: &[u8], now: Instant) -> Option<PartitionId> {
        if self.is_disabled() || self.len == 0 {
            return None;
        }
        let hash = self.hasher.hash_one(key);
        let pos = self.find_bucket(key, hash)?;
        let idx = self.buckets[pos];
        let confirmed_at = self.slots[idx as usize].confirmed_at;
        if self.is_expired(confirmed_at, now) {
            self.remove_bucket_pos(pos);
            self.unlink_slot(idx);
            self.maybe_compact();
            return None;
        }
        let partition = self.slots[idx as usize].partition;
        self.move_to_front(idx);
        Some(partition)
    }

    /// Inserts or updates `key -> partition` and refreshes its confirmation
    /// timestamp to `now`, evicting the LRU entry when at capacity.
    fn confirm(&mut self, key: &[u8], partition: PartitionId, now: Instant) {
        if self.is_disabled() {
            return;
        }
        let limit = self.max_entries.min(MAX_CACHE_CAP);
        let hash = self.hasher.hash_one(key);
        if let Some(pos) = self.find_bucket(key, hash) {
            let idx = self.buckets[pos];
            let slot = &mut self.slots[idx as usize];
            slot.partition = partition;
            slot.confirmed_at = now;
            self.move_to_front(idx);
            return;
        }
        while self.len >= limit {
            if !self.evict_lru() {
                return;
            }
        }
        if self.buckets.is_empty() {
            self.buckets = vec![NONE; 8];
        } else if (self.len + 1).saturating_mul(2) > self.buckets.len() {
            self.grow_buckets();
        }
        let boxed: Box<[u8]> = key.into();
        let slot_idx = if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = self.slots[idx as usize].next;
            self.slots[idx as usize] = CacheSlot {
                key: Some(boxed),
                confirmed_at: now,
                hash,
                partition,
                prev: NONE,
                next: self.head,
            };
            idx
        } else {
            let Ok(idx) = u32::try_from(self.slots.len()) else {
                return;
            };
            if idx == NONE {
                return;
            }
            self.slots.push(CacheSlot {
                key: Some(boxed),
                confirmed_at: now,
                hash,
                partition,
                prev: NONE,
                next: self.head,
            });
            idx
        };
        if self.head != NONE {
            self.slots[self.head as usize].prev = slot_idx;
        } else {
            self.tail = slot_idx;
        }
        self.head = slot_idx;
        self.len += 1;
        insert_bucket(&mut self.buckets, slot_idx, hash);
    }

    /// Refreshes `confirmed_at` (and updates `partition` if changed) only when
    /// `key` is already cached and still live; expired entries are evicted
    /// rather than resurrected, and uncached keys are never inserted.
    fn refresh_if_present(&mut self, key: &[u8], partition: PartitionId, now: Instant) {
        if self.is_disabled() || self.len == 0 {
            return;
        }
        let hash = self.hasher.hash_one(key);
        let Some(pos) = self.find_bucket(key, hash) else {
            return;
        };
        let idx = self.buckets[pos];
        let confirmed_at = self.slots[idx as usize].confirmed_at;
        if self.is_expired(confirmed_at, now) {
            self.remove_bucket_pos(pos);
            self.unlink_slot(idx);
            self.maybe_compact();
            return;
        }
        let slot = &mut self.slots[idx as usize];
        slot.partition = partition;
        slot.confirmed_at = now;
        self.move_to_front(idx);
    }

    /// Removes `key` if present, returning whether it existed.
    fn remove(&mut self, key: &[u8]) -> bool {
        if self.len == 0 {
            return false;
        }
        let hash = self.hasher.hash_one(key);
        let Some(pos) = self.find_bucket(key, hash) else {
            return false;
        };
        let idx = self.buckets[pos];
        self.remove_bucket_pos(pos);
        self.unlink_slot(idx);
        self.maybe_compact();
        true
    }

    fn evict_lru(&mut self) -> bool {
        let idx = self.tail;
        if idx == NONE {
            return false;
        }
        let hash = self.slots[idx as usize].hash;
        self.remove_slot_by_idx(idx, hash);
        true
    }

    fn remove_slot_by_idx(&mut self, idx: u32, hash: u64) {
        if !self.buckets.is_empty() {
            let mask = self.buckets.len() - 1;
            let mut pos = (hash as usize) & mask;
            for _ in 0..self.buckets.len() {
                let b = self.buckets[pos];
                if b == idx {
                    self.remove_bucket_pos(pos);
                    break;
                }
                if b == NONE {
                    break;
                }
                pos = (pos + 1) & mask;
            }
        }
        self.unlink_slot(idx);
    }

    fn remove_bucket_pos(&mut self, pos: usize) {
        let mask = self.buckets.len() - 1;
        let mut hole = pos;
        let mut cur = (hole + 1) & mask;
        for _ in 0..self.buckets.len() {
            let candidate = self.buckets[cur];
            if candidate == NONE {
                self.buckets[hole] = NONE;
                return;
            }
            let home = (self.slots[candidate as usize].hash as usize) & mask;
            let dist_cur = cur.wrapping_sub(home) & mask;
            let dist_hole = hole.wrapping_sub(home) & mask;
            if dist_hole < dist_cur {
                self.buckets[hole] = candidate;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
        self.buckets[hole] = NONE;
    }

    fn move_to_front(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev != NONE {
            self.slots[prev as usize].next = next;
        }
        if next != NONE {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        self.slots[idx as usize].prev = NONE;
        self.slots[idx as usize].next = self.head;
        if self.head != NONE {
            self.slots[self.head as usize].prev = idx;
        }
        self.head = idx;
    }

    fn unlink_slot(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev != NONE {
            self.slots[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NONE {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        let slot = &mut self.slots[idx as usize];
        slot.key = None;
        slot.prev = NONE;
        slot.next = self.free_head;
        self.free_head = idx;
        self.len = self.len.saturating_sub(1);
    }

    fn grow_buckets(&mut self) {
        let new_cap = self.buckets.len().saturating_mul(2).max(8);
        let mut buckets = vec![NONE; new_cap];
        let mut cur = self.head;
        while cur != NONE {
            let slot = &self.slots[cur as usize];
            insert_bucket(&mut buckets, cur, slot.hash);
            cur = slot.next;
        }
        self.buckets = buckets;
    }

    fn maybe_compact(&mut self) {
        if self.len == 0 {
            if self.slots.len() > COMPACT_FLOOR {
                self.clear();
            }
            return;
        }
        if self.slots.len() > COMPACT_FLOOR && self.len.saturating_mul(4) < self.slots.len() {
            let mut new_slots = Vec::with_capacity(self.len);
            let new_cap = self.len.saturating_mul(2).next_power_of_two().max(8);
            let mut new_buckets = vec![NONE; new_cap];
            let mut cur = self.head;
            let mut i = 0u32;
            let total = self.len as u32;
            while cur != NONE {
                let slot = &mut self.slots[cur as usize];
                let next = slot.next;
                let key = slot.key.take();
                let confirmed_at = slot.confirmed_at;
                let hash = slot.hash;
                let partition = slot.partition;
                new_slots.push(CacheSlot {
                    key,
                    confirmed_at,
                    hash,
                    partition,
                    prev: if i == 0 { NONE } else { i - 1 },
                    next: if i + 1 == total { NONE } else { i + 1 },
                });
                insert_bucket(&mut new_buckets, i, hash);
                i += 1;
                cur = next;
            }
            self.slots = new_slots;
            self.buckets = new_buckets;
            self.head = if total == 0 { NONE } else { 0 };
            self.tail = if total == 0 { NONE } else { total - 1 };
            self.free_head = NONE;
        }
    }
}

#[inline]
fn is_key_bearing(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Command | Kind::Query | Kind::Signal | Kind::Subscribe | Kind::Unsubscribe
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HopTarget {
    /// An address from the initial `nodes` slice, by index.
    Node(usize),
    /// A learned address outside `nodes`, with its fleet [`NodeId`] if known.
    Learned {
        addr: SocketAddr,
        node: Option<NodeId>,
    },
}

/// A cached connection to a learned address outside the initial `nodes` slice.
struct LearnedClient {
    client: Client,
    #[cfg(feature = "tls")]
    verified_node: Option<NodeId>,
}

fn target_addr(nodes: &[SocketAddr], target: HopTarget) -> Option<SocketAddr> {
    match target {
        HopTarget::Node(idx) => nodes.get(idx).copied(),
        HopTarget::Learned { addr, .. } => Some(addr),
    }
}

fn is_routable_redirect(addr: SocketAddr) -> bool {
    !addr.ip().is_unspecified() && !addr.ip().is_multicast() && addr.port() != 0
}

fn parse_routable_addr(text: &str) -> Option<SocketAddr> {
    text.parse::<SocketAddr>()
        .ok()
        .filter(|&addr| is_routable_redirect(addr))
}

fn route_matches_entry(route: &Route, entry: &Entry, own: bool) -> bool {
    route.count() == entry.count()
        && route.epoch() == entry.epoch()
        && route.view() == entry.view()
        && route.own() == own
        && route.members().len() == entry.members().len()
        && route
            .members()
            .iter()
            .copied()
            .eq(entry.members().iter().map(Member::node))
}

/// Extracts the shared `<suffix>` when a TLS server name follows the fleet
/// convention `n<node>.<suffix>` with a canonical [`NodeId`] in `0..65535`.
#[cfg(feature = "tls")]
fn parse_fleet_node_suffix(name: &str) -> Option<&str> {
    let rest = name.strip_prefix('n')?;
    let (digits, suffix) = rest.split_once('.')?;
    if digits.is_empty()
        || suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    let node: u16 = digits.parse().ok()?;
    if node == u16::MAX {
        return None;
    }
    Some(suffix)
}

/// What a group's connections are made with when they go over TLS.
#[cfg(feature = "tls")]
struct Tls {
    /// The roots and the protocol, shared by every connection.
    settings: Arc<crate::tls::Settings>,
    /// The name each configured seed node's certificate is checked against.
    names: Vec<rustls::pki_types::ServerName<'static>>,
    /// Shared fleet DNS suffix (`n<node>.<suffix>`) when every seed name
    /// matches that convention; `None` disables dialing learned addresses
    /// outside `nodes`.
    suffix: Option<String>,
}

#[cfg(feature = "tls")]
impl Tls {
    fn learned_name(&self, node: Option<NodeId>) -> Option<rustls::pki_types::ServerName<'static>> {
        let node = node.filter(|&n| n != u16::MAX)?;
        let suffix = self.suffix.as_deref()?;
        crate::tls::server_name(&format!("n{node}.{suffix}")).ok()
    }
}

/// A client of a replication group: the group's nodes, by replica number,
/// and a connection to each node it has needed.
///
/// Every node of a group takes every request, but only the primary of the
/// key's partition decides it. A non-primary or non-holder refuses with
/// [`RefusalCode::NotLeader`], naming the primary (by address in field 1 of
/// the TLV block, or by replica number). A node whose mapping says the key
/// belongs to another partition refuses with [`RefusalCode::Moved`], naming
/// that partition when known. A group client sends each request to the node
/// that last answered (or that the last refusal steered it to). When refused
/// with `NotLeader` or `Moved`, it follows the redirect if the message is
/// safe to send again, up to one shared hop bound ([`MAX_HOPS`], default 3,
/// adjustable with [`GroupClient::set_max_hops`]), returning the last refusal
/// once the bound is reached. Any other refusal, and any redirect that names
/// no other node, is returned immediately.
///
/// What is safe to send again is what [`Message::safe_to_repeat`] says: a
/// query, a subscribe or an unsubscribe, and a command with an idempotency
/// key. A command sent with [`GroupClient::command`] carries a key the
/// client makes, so that sending it again cannot carry it out twice: a
/// primary that steps down refuses what it took and had not yet committed,
/// and the next primary may have committed it all the same. Sent again with
/// its key, it is answered as it was decided, or decided once (D42). A
/// command made with [`Message::command`] and no key, and a signal, are not
/// sent again: [`call`](GroupClient::call) returns the `NotLeader` refusal,
/// and the command or signal may or may not have taken effect.
///
/// ```no_run
/// use zero_rs_client::{GroupClient, Reply};
///
/// let nodes = vec![
///     "10.0.0.1:7070".parse().unwrap(),
///     "10.0.0.2:7070".parse().unwrap(),
///     "10.0.0.3:7070".parse().unwrap(),
/// ];
/// let mut group = GroupClient::new(nodes);
/// match group.command("deposit", "account-7", "100")? {
///     Reply::Accepted { position, .. } => println!("done at {position:?}"),
///     other => println!("{other:?}"),
/// }
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct GroupClient {
    nodes: Vec<SocketAddr>,
    #[cfg(feature = "tls")]
    tls: Option<Tls>,
    config: ClientConfig,
    clients: Vec<Option<Client>>,
    /// Cached connections learned from `NotLeader` / `Routes` addresses that
    /// are not in `nodes`. Over TLS, populated only when the seed names share
    /// a fleet `n<node>.<suffix>` convention and the server passes full TLS
    /// verification for `n<node>.<suffix>` under the configured roots.
    learned: HashMap<SocketAddr, LearnedClient>,
    /// Per-partition route table and node address book backed by
    /// [`zr_core::placement::Routes`], seeded with `nodes`.
    routes: Routes,
    /// Partitions currently tracked in `routes`, bounded by
    /// [`MAX_ROUTE_PARTITIONS`].
    route_partitions: BTreeSet<PartitionId>,
    /// Reverse lookup from routable client address to fleet [`NodeId`], learned
    /// from `NotLeader` TLV fields and route updates.
    addr_to_node: HashMap<SocketAddr, NodeId>,
    /// Learned redirect addresses permanently barred after a trust or protocol
    /// failure (capped at [`MAX_KNOWN_NODES`]).
    barred: HashSet<SocketAddr>,
    /// The node index a request goes to first when no per-partition route or
    /// learned fallback applies.
    at: usize,
    /// When set, the learned redirect address a request goes to first when no
    /// per-partition route applies.
    learned_at: Option<(SocketAddr, Option<NodeId>)>,
    /// Set by [`GroupClient::set_node`] so the very next call starts at the
    /// explicitly chosen node before consulting partition routes or the
    /// exception cache.
    pin_next: bool,
    /// Fallback `partition -> target` hints for partitions answered without a
    /// node-numbered [`Route`].
    partition_targets: HashMap<PartitionId, HopTarget>,
    /// Bounded LRU + TTL cache of `placement_key -> PartitionId` exceptions
    /// learned from [`RefusalCode::Moved`].
    exceptions: ExceptionCache,
    /// Partition rule used to extract placement keys for `exceptions`.
    partition_rule: PartitionRule,
    /// Whether `partition_rule` was set explicitly by the caller.
    rule_explicit: bool,
    /// Known partition count used to validate partition identifiers carried in
    /// refusals and route updates.
    known_partitions: Option<u32>,
    /// Whether `known_partitions` was set explicitly by the caller.
    partitions_explicit: bool,
    /// Default partitioner learned from the server hello, if advertised.
    partitioner: Option<Partitioner>,
    /// Shared maximum number of `NotLeader` and `Moved` hops per call.
    max_hops: u32,
    connect_timeout: Duration,
    read_timeout: Option<Duration>,
    hops: u64,
    /// The high half of every idempotency key this client makes, and the
    /// low half of the next.
    key_base: u64,
    next_key: u64,
    /// Whether per-partition attached connections to each partition's leader
    /// are enabled (off by default).
    affine: bool,
    /// Open per-partition attached connections, at most one per partition
    /// (capped at [`MAX_ATTACHED_PARTITIONS`]). Moving one partition's leader
    /// touches only that partition's entry.
    attached: BTreeMap<PartitionId, AttachedConn>,
    /// Per-`(addr, partition)` exponential backoff after a refused `ATTACH` or
    /// early close before `ATTACHED` (capped at [`MAX_ATTACH_BACKOFF_ENTRIES`]).
    attach_backoff: HashMap<(SocketAddr, PartitionId), AttachBackoff>,
    /// Cached per-address `CAP_AFFINE` capability learned from `ServerHello`
    /// (capped at [`MAX_KNOWN_NODES`]).
    addr_supports_affine: HashMap<SocketAddr, bool>,
    /// Initial backoff duration after a refused `ATTACH`.
    attach_backoff_initial: Duration,
    /// Maximum backoff duration after repeated `ATTACH` refusals.
    attach_backoff_max: Duration,
    /// Optional key rewrite matching server-side routing rewrites.
    key_rewrite: Option<KeyRewrite>,
    /// Replies received on an attached connection whose position named another
    /// partition.
    misrouted: u64,
    /// Fleet `cluster_id` pinned explicitly via [`GroupClient::with_cluster`]
    /// or learned from the first server hello carrying one.
    pinned_cluster: Option<u64>,
    /// Whether `pinned_cluster` was pinned explicitly via
    /// [`GroupClient::with_cluster`].
    cluster_explicit: bool,
    /// Observed `ServerHello::cluster_id` per configured seed index (`None`
    /// until that seed has completed a hello).
    seed_clusters: Vec<Option<Option<u64>>>,
    /// Permanent fatal error latched when two configured seed nodes disagree on
    /// `cluster_id` (or when an invalid zero `with_cluster(0)` pin was given).
    seed_cluster_mismatch: Option<String>,
}

/// Builds a placement [`Entry`] from raw member tuples and an optional leader
/// address, filtering candidate `USE_CLIENT` addresses with `addr_allowed`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_entry_with(
    routes: &Routes,
    fallback_nodes: &[SocketAddr],
    partition: PartitionId,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    leader_addr: Option<&str>,
    raw_members: &[(NodeId, &str)],
    allow_node_index_fallback: bool,
    mut addr_allowed: impl FnMut(SocketAddr, Option<NodeId>) -> bool,
) -> Option<Entry> {
    if partition >= MAX_PARTITIONS {
        return None;
    }
    let parsed_leader_addr = leader_addr.and_then(parse_routable_addr);
    let mut members: Vec<Member> = Vec::new();
    let mut seen = BTreeSet::new();
    for &(node, addr_text) in raw_members {
        if node == u16::MAX || !seen.insert(node) {
            continue;
        }
        if members.len() >= MAX_MEMBERS {
            break;
        }
        let client_addr = parse_routable_addr(addr_text)
            .or_else(|| {
                (Some(node) == leader)
                    .then_some(parsed_leader_addr)
                    .flatten()
            })
            .or_else(|| routes.address(node).and_then(parse_routable_addr))
            .filter(|&a| addr_allowed(a, Some(node)));
        let address = match client_addr {
            Some(a) => Address::new(USE_CLIENT, &a.to_string()).ok()?,
            None => Address::new(USE_PEER, PLACEHOLDER_ADDR).ok()?,
        };
        members.push(Member::new(node, 0, vec![address]).ok()?);
    }
    if members.is_empty()
        && let Some(l) = leader
        && l != u16::MAX
    {
        let fallback_addr = parsed_leader_addr
            .or_else(|| routes.address(l).and_then(parse_routable_addr))
            .or_else(|| {
                allow_node_index_fallback
                    .then(|| fallback_nodes.get(usize::from(l)).copied())
                    .flatten()
                    .filter(|&a| is_routable_redirect(a))
            })
            .filter(|&a| addr_allowed(a, Some(l)));
        if let Some(a) = fallback_addr
            && let Ok(address) = Address::new(USE_CLIENT, &a.to_string())
            && let Ok(member) = Member::new(l, 0, vec![address])
        {
            members.push(member);
        }
    }
    if members.is_empty() {
        return None;
    }
    let entry_leader = leader.filter(|&l| members.iter().any(|m| m.node() == l));
    let entry_view = view.filter(|&v| v != u64::MAX && entry_leader.is_some());
    Entry::new(partition, count, epoch, entry_view, entry_leader, members).ok()
}

pub(crate) fn decode_refusal_route_entry_with(
    routes: &Routes,
    partition: PartitionId,
    refusal: &Refusal,
    fallback_nodes: &[SocketAddr],
    addr_allowed: impl FnMut(SocketAddr, Option<NodeId>) -> bool,
) -> Option<Entry> {
    let route = refusal.route.as_deref();
    let raw_members: Vec<(NodeId, &str)> = route
        .map(|r| {
            r.members
                .iter()
                .map(|(n, a)| (*n, a.as_str()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let leader_addr = route.and_then(|r| r.address.as_deref());
    let epoch = route.and_then(|r| r.epoch).unwrap_or(0);
    let view = route.and_then(|r| r.view);
    let count = route.map_or(0, |r| r.count);
    let allow_index = raw_members.is_empty();
    build_entry_with(
        routes,
        fallback_nodes,
        partition,
        count,
        epoch,
        view,
        refusal.leader,
        leader_addr,
        &raw_members,
        allow_index,
        addr_allowed,
    )
}

/// Decodes a `NotLeader` [`Refusal`]'s `RefusalRoute` TLV fields into a
/// placement [`Entry`] suitable for [`Routes::refused`].
#[doc(hidden)]
pub fn decode_refusal_route_entry(
    routes: &Routes,
    partition: PartitionId,
    refusal: &Refusal,
    fallback_nodes: &[SocketAddr],
) -> Option<Entry> {
    decode_refusal_route_entry_with(routes, partition, refusal, fallback_nodes, |_, _| true)
}

pub(crate) struct AppliedRefusal {
    pub(crate) entry: Option<Entry>,
    pub(crate) accepted: bool,
    pub(crate) preferred: Option<NodeId>,
    pub(crate) applied: bool,
}

pub(crate) fn apply_refusal_entry_to_routes(
    routes: &mut Routes,
    partition: PartitionId,
    from_node: NodeId,
    current_addr: &str,
    entry: Option<Entry>,
    own: bool,
) -> AppliedRefusal {
    let prev_fresher_leader = routes.route(partition).and_then(|r| {
        let e = entry.as_ref()?;
        let incoming_rank = (e.count(), e.epoch(), e.view());
        let existing_rank = (r.count(), r.epoch(), r.view());
        let own_override = own && !r.own() && r.failed();
        let existing_wins =
            existing_rank > incoming_rank || (r.own() && !own && existing_rank == incoming_rank);
        if !own_override
            && !r.failed()
            && !r.stale()
            && existing_wins
            && r.leader().is_some_and(|l| l != from_node)
        {
            r.leader()
        } else {
            None
        }
    });
    if entry.is_none() && routes.route(partition).is_none() {
        return AppliedRefusal {
            entry: None,
            accepted: false,
            preferred: None,
            applied: false,
        };
    }
    let hop_node = routes.refused(partition, from_node, current_addr, entry.as_ref(), own);
    let accepted = entry.as_ref().is_some_and(|e| {
        routes
            .route(partition)
            .is_some_and(|r| route_matches_entry(r, e, own))
    });
    let preferred = prev_fresher_leader
        .filter(|&l| {
            routes
                .route(partition)
                .is_some_and(|r| !r.failed() && r.leader() == Some(l))
        })
        .or(hop_node);
    AppliedRefusal {
        entry,
        accepted,
        preferred,
        applied: true,
    }
}

/// Decodes a `NotLeader` [`Refusal`]'s `RefusalRoute` TLV fields and applies
/// the resulting [`Entry`] to `routes`, returning the preferred next [`NodeId`]
/// to try while keeping a fresher live non-failed leader when one exists.
#[doc(hidden)]
pub fn apply_refusal_to_routes(
    routes: &mut Routes,
    partition: PartitionId,
    from_node: NodeId,
    current_addr: &str,
    refusal: &Refusal,
    fallback_nodes: &[SocketAddr],
) -> Option<NodeId> {
    let own = refusal.route.as_deref().is_some_and(|r| r.own);
    let entry = decode_refusal_route_entry(routes, partition, refusal, fallback_nodes);
    apply_refusal_entry_to_routes(routes, partition, from_node, current_addr, entry, own).preferred
}

impl GroupClient {
    /// A client of the group whose nodes listen at `nodes`, in the order of
    /// their replica numbers (or any subset of a fleet as seeds). It connects
    /// to a node when it first needs it.
    pub fn new(nodes: Vec<SocketAddr>) -> GroupClient {
        GroupClient::with_config(nodes, ClientConfig::default())
    }

    /// A client of the group whose nodes listen at `nodes`, whose
    /// connections are held to `config`.
    pub fn with_config(nodes: Vec<SocketAddr>, config: ClientConfig) -> GroupClient {
        // Keys of different clients must differ: the high half is drawn at
        // random, as the standard library seeds its hash maps.
        let key_base = RandomState::new().hash_one(SystemTime::now());
        let seed_strings: Vec<String> = nodes.iter().map(SocketAddr::to_string).collect();
        let seed_count = nodes.len();
        GroupClient {
            clients: nodes.iter().map(|_| None).collect(),
            learned: HashMap::new(),
            routes: Routes::new(MAX_PARTITIONS, seed_strings),
            route_partitions: BTreeSet::new(),
            addr_to_node: HashMap::new(),
            barred: HashSet::new(),
            nodes,
            #[cfg(feature = "tls")]
            tls: None,
            config,
            at: 0,
            learned_at: None,
            pin_next: false,
            partition_targets: HashMap::new(),
            exceptions: ExceptionCache::new(
                DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES,
                DEFAULT_EXCEPTION_CACHE_TTL,
            ),
            partition_rule: PartitionRule::WholeKey,
            rule_explicit: false,
            known_partitions: None,
            partitions_explicit: false,
            partitioner: None,
            max_hops: MAX_HOPS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: None,
            hops: 0,
            key_base,
            next_key: 0,
            affine: false,
            attached: BTreeMap::new(),
            attach_backoff: HashMap::new(),
            addr_supports_affine: HashMap::new(),
            attach_backoff_initial: DEFAULT_ATTACH_BACKOFF,
            attach_backoff_max: MAX_ATTACH_BACKOFF,
            key_rewrite: None,
            misrouted: 0,
            pinned_cluster: None,
            cluster_explicit: false,
            seed_clusters: vec![None; seed_count],
            seed_cluster_mismatch: None,
        }
    }

    /// A client of the group whose nodes listen at the addresses in `nodes`,
    /// in the order of their replica numbers, whose connections all go over
    /// TLS and are held to `config`.
    ///
    /// Each connection is made as [`Client::connect_tls`] makes one: the
    /// node has to present a certificate that chains to one of `roots` and
    /// is valid for the name given with its address, and has to agree to the
    /// native protocol. A request that is sent again to the node a refusal
    /// names goes over TLS like any other. When every configured seed name
    /// follows the fleet naming form `n<node>.<suffix>` with the same suffix,
    /// a learned node `id` is verified against `n<id>.<suffix>` under `roots`;
    /// otherwise learned addresses outside `nodes` are never dialed.
    #[cfg(feature = "tls")]
    pub fn with_tls(
        nodes: &[(SocketAddr, &str)],
        roots: rustls::RootCertStore,
        config: ClientConfig,
    ) -> io::Result<GroupClient> {
        let names = nodes
            .iter()
            .map(|(_, name)| crate::tls::server_name(name))
            .collect::<io::Result<Vec<_>>>()?;
        let suffix = nodes
            .first()
            .and_then(|(_, first)| parse_fleet_node_suffix(first))
            .filter(|&suf| {
                nodes[1..]
                    .iter()
                    .all(|(_, name)| parse_fleet_node_suffix(name) == Some(suf))
            })
            .map(str::to_owned);
        let settings = crate::tls::settings(roots, zr_wire::ALPN)?;
        let addrs = nodes.iter().map(|(addr, _)| *addr).collect();
        let mut group = GroupClient::with_config(addrs, config);
        group.tls = Some(Tls {
            settings,
            names,
            suffix,
        });
        Ok(group)
    }

    /// Pins this client to the formatted fleet identified by `cluster_id`.
    ///
    /// Every seed, learned redirect, and partition-attached connection must
    /// advertise `Some(cluster_id)` in its `ServerHello`; any connection
    /// advertising a different `cluster_id` (or none) fails closed before any
    /// request is sent on it. Passing `0` latches an invalid-pin error so all
    /// calls fail immediately.
    pub fn with_cluster(mut self, cluster_id: u64) -> GroupClient {
        if cluster_id == 0 {
            self.seed_cluster_mismatch = Some("cluster_id pin must be non-zero".to_string());
        } else {
            self.pinned_cluster = Some(cluster_id);
            self.cluster_explicit = true;
        }
        self
    }

    /// The fleet `cluster_id` currently pinned on this client (either set up
    /// front with [`GroupClient::with_cluster`] or learned from the first
    /// server hello carrying one), if any.
    pub fn cluster_id(&self) -> Option<u64> {
        self.pinned_cluster
    }

    /// Sets how long to wait for a connection to a node. Over TLS that
    /// includes the handshake. The node's answer to the hello has as long
    /// again, or, over TLS, what is left of it.
    pub fn set_connect_timeout(&mut self, timeout: Duration) {
        self.connect_timeout = timeout;
    }

    /// Sets the read timeout of every connection, as
    /// [`Client::set_read_timeout`] does, for those made from now on too.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        for client in self.clients.iter_mut().flatten() {
            client.set_read_timeout(timeout)?;
        }
        for entry in self.learned.values_mut() {
            entry.client.set_read_timeout(timeout)?;
        }
        for entry in self.attached.values_mut() {
            entry.client.set_read_timeout(timeout)?;
        }
        Ok(())
    }

    /// Enables or disables per-partition attached connections to each
    /// partition's leader node (off by default).
    ///
    /// When enabled, requests for a partition whose leader is known are sent
    /// over a connection attached to that partition's thread on its leader
    /// node when the server advertises partition attachment and the request
    /// fits attached limits. On `NotLeader`, only that partition's attached
    /// connection moves to the named leader while every other partition's
    /// attached connection stays open. Disabling closes any open attached
    /// connections and clears attach backoff state.
    pub fn set_affine(&mut self, on: bool) {
        self.affine = on;
        if !on {
            self.attached.clear();
            self.attach_backoff.clear();
        }
    }

    /// Whether per-partition leader attachment is enabled on this client.
    pub fn is_affine(&self) -> bool {
        self.affine
    }

    /// Sets the initial and maximum exponential backoff after a node refuses
    /// `ATTACH` for a partition or closes before answering `ATTACHED`.
    /// Defaults are [`DEFAULT_ATTACH_BACKOFF`] (1 s) and
    /// [`MAX_ATTACH_BACKOFF`] (30 s).
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if either duration is zero or
    /// if `initial > max`.
    pub fn set_attach_backoff(&mut self, initial: Duration, max: Duration) -> io::Result<()> {
        if initial.is_zero() || max.is_zero() || initial > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "attach backoff durations must be non-zero with initial <= max",
            ));
        }
        self.attach_backoff_initial = initial;
        self.attach_backoff_max = max;
        for entry in self.attach_backoff.values_mut() {
            entry.backoff = entry.backoff.min(max);
        }
        Ok(())
    }

    /// Installs a client-side key transform used before placement-key
    /// extraction and partition hashing, matching server-side routing key
    /// rewrites such as tenancy prefixes. Clears cached routing exceptions.
    pub fn set_key_rewrite(&mut self, rewrite: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) {
        self.key_rewrite = Some(Box::new(rewrite));
        self.exceptions.clear();
    }

    /// Clears any key transform installed by
    /// [`set_key_rewrite`](GroupClient::set_key_rewrite) and clears cached
    /// routing exceptions.
    pub fn clear_key_rewrite(&mut self) {
        self.key_rewrite = None;
        self.exceptions.clear();
    }

    /// Number of partitions currently holding an open attached connection.
    pub fn attached_count(&self) -> usize {
        self.attached.len()
    }

    /// Whether `partition` currently holds an open attached connection.
    pub fn is_attached(&self, partition: PartitionId) -> bool {
        self.attached.contains_key(&partition)
    }

    /// The node address where `partition` currently holds an open attached
    /// connection, if any.
    pub fn attached_addr(&self, partition: PartitionId) -> Option<SocketAddr> {
        self.attached.get(&partition).map(|entry| entry.addr)
    }

    /// Number of replies received on an attached connection whose position
    /// named another partition than the one that connection is attached to.
    pub fn misrouted(&self) -> u64 {
        self.misrouted
    }

    /// The node a request goes to first: the one that last answered.
    pub fn node(&self) -> usize {
        self.at
    }

    /// Sends the next request to node `node` first.
    pub fn set_node(&mut self, node: usize) {
        if node < self.nodes.len() {
            self.at = node;
            self.learned_at = None;
            self.pin_next = true;
        }
    }

    /// Maximum number of placement-key exceptions retained in the client cache
    /// (defaults to [`DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES`]; `0` disables
    /// caching).
    pub fn exception_cache_max_entries(&self) -> usize {
        self.exceptions.max_entries()
    }

    /// Sets the maximum number of placement-key exceptions retained in the
    /// client cache. Setting `0` disables caching and clears existing entries.
    pub fn set_exception_cache_max_entries(&mut self, max_entries: usize) {
        self.exceptions.set_max_entries(max_entries);
    }

    /// Lifetime of each cached placement-key exception after it was last
    /// confirmed (defaults to [`DEFAULT_EXCEPTION_CACHE_TTL`];
    /// [`Duration::ZERO`] disables caching).
    pub fn exception_cache_ttl(&self) -> Duration {
        self.exceptions.ttl()
    }

    /// Sets how long each cached placement-key exception remains valid after
    /// it was last confirmed. Setting [`Duration::ZERO`] disables caching and
    /// clears existing entries.
    pub fn set_exception_cache_ttl(&mut self, ttl: Duration) {
        self.exceptions.set_ttl(ttl);
    }

    /// Number of entries currently stored in the routing exception cache
    /// (including entries awaiting lazy expiry on next access).
    pub fn exception_cache_len(&self) -> usize {
        self.exceptions.len()
    }

    /// Returns the currently cached unexpired partition override for
    /// `placement_key`, without updating LRU order or extending its TTL.
    pub fn cached_exception(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.exceptions.peek(placement_key, Instant::now())
    }

    /// Clears every entry from the placement-key routing exception cache.
    pub fn clear_exception_cache(&mut self) {
        self.exceptions.clear();
    }

    /// The [`PartitionRule`] used to extract placement keys for the routing
    /// exception cache.
    pub fn partition_rule(&self) -> PartitionRule {
        self.partition_rule
    }

    /// Explicitly sets the [`PartitionRule`] used to extract placement keys
    /// for the routing exception cache, clearing cached entries if the rule
    /// changes.
    pub fn set_partition_rule(&mut self, rule: PartitionRule) -> Result<(), PlacementKeyError> {
        rule.validate()?;
        if rule != self.partition_rule {
            self.partition_rule = rule;
            self.exceptions.clear();
            if let Some(partitioner) = self.partitioner {
                self.partitioner = partitioner.with_rule(rule).ok();
            }
        }
        self.rule_explicit = true;
        Ok(())
    }

    /// Explicitly sets (or clears, with `None` or `Some(0)`) the partition
    /// count used to validate partition identifiers carried in refusals and
    /// route updates. Any cached entry at or above the new count is removed.
    pub fn set_partitions(&mut self, partitions: Option<u32>) {
        let count = partitions.filter(|&n| n > 0);
        self.known_partitions = count;
        self.partitions_explicit = count.is_some();
        if let Some(n) = count {
            self.exceptions.retain_below(n);
            self.partition_targets.retain(|&p, _| p < n);
            self.route_partitions.retain(|&p| p < n);
            self.attached.retain(|&p, _| p < n);
            self.attach_backoff.retain(|&(_, p), _| p < n);
            if let Some(partitioner) = self.partitioner {
                self.partitioner = Partitioner::with_routing_hash(n, partitioner.routing_hash())
                    .with_rule(self.partition_rule)
                    .ok();
            }
        } else {
            self.partitioner = None;
        }
    }

    /// Returns the learned placement [`Route`] for `partition`, if known.
    pub fn route(&self, partition: PartitionId) -> Option<&Route> {
        self.partition_valid(partition)
            .then(|| self.routes.route(partition))
            .flatten()
    }

    /// Returns the partition for `key` from the routing exception cache or
    /// server-advertised [`Partitioner`] without mutating LRU state.
    pub fn partition_of(&self, key: &[u8]) -> Option<PartitionId> {
        let effective = self.effective_key(key);
        let pk = self.partition_rule.placement_key(&effective).ok()?;
        if let Some(partition) = self.exceptions.peek(pk, Instant::now()) {
            return Some(partition);
        }
        self.partitioner.map(|p| p.partition_of(&effective))
    }

    fn effective_key<'a>(&self, key: &'a [u8]) -> Cow<'a, [u8]> {
        match &self.key_rewrite {
            Some(rewrite) => Cow::Owned(rewrite(key)),
            None => Cow::Borrowed(key),
        }
    }

    /// Merges a placement [`Entry`] into this client's per-partition [`Routes`]
    /// table (`own` if obtained directly from a member replica's committed
    /// record rather than relayed from a non-holder's placement table).
    ///
    /// Unroutable addresses and addresses disallowed under TLS trust rules are
    /// ignored rather than entered into the client address book.
    pub fn update_route(&mut self, entry: &Entry, own: bool) {
        let p = entry.partition();
        if !self.partition_valid(p) || p >= MAX_PARTITIONS {
            return;
        }
        if !self.route_partitions.contains(&p)
            && self.route_partitions.len() >= MAX_ROUTE_PARTITIONS
        {
            return;
        }
        let Some(sanitized) = self.sanitize_entry(entry) else {
            return;
        };
        self.routes.learn(&sanitized, own);
        let accepted = self
            .routes
            .route(p)
            .is_some_and(|r| route_matches_entry(r, &sanitized, own));
        for m in sanitized.members() {
            if let Some(addr_str) = m.address(USE_CLIENT)
                && let Some(addr) = parse_routable_addr(addr_str)
            {
                let overwrite = own && accepted && self.routes.address(m.node()) == Some(addr_str);
                self.record_node_addr(m.node(), addr, overwrite);
            }
        }
        self.route_partitions.insert(p);
        self.partition_targets.remove(&p);
        if let Some(leader_node) = self.routes.route(p).and_then(|r| r.leader())
            && let Some(leader_addr) = self
                .routes
                .address(leader_node)
                .and_then(parse_routable_addr)
        {
            match self.target_from_addr(leader_addr, Some(leader_node)) {
                Some(target) => self.drop_attached_if_not_target(p, target),
                None => {
                    self.attached.remove(&p);
                }
            }
        }
    }

    /// Records a partition's member list and optional primary (for example from
    /// an administrative `Members` response) as an authoritative member route
    /// at `epoch`.
    pub fn record_members(
        &mut self,
        partition: PartitionId,
        epoch: u64,
        leader: Option<NodeId>,
        members: &[(NodeId, &str)],
    ) {
        if !self.partition_valid(partition) || partition >= MAX_PARTITIONS {
            return;
        }
        let Some(entry) = self.build_entry(partition, 0, epoch, None, leader, None, members, true)
        else {
            return;
        };
        self.update_route(&entry, true);
    }

    /// Resolves `key` using the routing exception cache first, falling back to
    /// the server-advertised [`Partitioner`] hash when known.
    pub fn route_partition(
        &mut self,
        key: &[u8],
    ) -> Result<Option<PartitionId>, PlacementKeyError> {
        self.route_partition_at(key, Instant::now())
    }

    /// Same as [`GroupClient::route_partition`], evaluated at monotonic instant
    /// `now`.
    pub fn route_partition_at(
        &mut self,
        key: &[u8],
        now: Instant,
    ) -> Result<Option<PartitionId>, PlacementKeyError> {
        let effective = self.effective_key(key);
        let pk = self.partition_rule.placement_key(&effective)?;
        if let Some(partition) = self.exceptions.get(pk, now) {
            return Ok(Some(partition));
        }
        Ok(self.partitioner.map(|p| p.partition_of(&effective)))
    }

    /// The shared maximum number of `NotLeader` and `Moved` redirects followed
    /// for a single safe-to-repeat call (defaults to [`MAX_HOPS`]).
    pub fn max_hops(&self) -> u32 {
        self.max_hops
    }

    /// Sets the shared maximum number of `NotLeader` and `Moved` redirects
    /// followed for a single safe-to-repeat call.
    pub fn set_max_hops(&mut self, max_hops: u32) {
        self.max_hops = max_hops;
    }

    /// How many requests were sent again to the node a refusal named.
    pub fn hops(&self) -> u64 {
        self.hops
    }

    /// The connection to node `node`, made if there is none.
    pub fn client(&mut self, node: usize) -> io::Result<&mut Client> {
        self.check_seed_cluster()?;
        if node >= self.nodes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the group has no node {node}"),
            ));
        }
        if self.clients[node].is_none() {
            let addr = self.nodes[node];
            let mut client = self.connect(node)?;
            client.set_read_timeout(self.read_timeout)?;
            self.observe_hello(HopTarget::Node(node), addr, &client)?;
            self.clients[node] = Some(client);
        }
        match self.clients[node].as_mut() {
            Some(client) => Ok(client),
            None => Err(io::Error::other("the connection was just made")),
        }
    }

    /// Connects to node `node`, over TLS if that is how this client was
    /// made. The connect timeout is for the whole of it.
    fn connect(&self, node: usize) -> io::Result<Client> {
        let addr = self.nodes[node];
        let config = self.config.clone();
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            let deadline = Instant::now().checked_add(self.connect_timeout);
            let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
            let name = tls.names[node].clone();
            let settings = tls.settings.clone();
            return Client::over_tls(stream, name, settings, config, deadline);
        }
        let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
        Client::plain(stream, config, self.connect_timeout)
    }

    /// Sends a message and waits for its final reply. `NotLeader` and `Moved`
    /// refusals update the per-partition route table and steer the next
    /// request; when [`Message::safe_to_repeat`] holds, this request is sent
    /// again under one shared hop bound ([`Self::max_hops`], defaulting to
    /// [`MAX_HOPS`]).
    ///
    /// Safe to send again is what [`Message::safe_to_repeat`] says: a query,
    /// a subscribe or an unsubscribe, and a command with an idempotency key,
    /// which [`command`](GroupClient::command) always gives one. For
    /// `NotLeader`, TLV fields 1 to 7 update the client's [`Routes`] table
    /// (ranking by `(count, epoch, view)`, preferring a holder's own answer
    /// once a relayed route has failed, and enforcing TLS trust rules on
    /// learned addresses). For `Moved`, the learned route or hint for the
    /// named partition is preferred, falling back to rotating through the
    /// configured nodes. Once `max_hops` redirects have been followed, the
    /// last refusal is returned. Any other message (a command made with
    /// [`Message::command`] and no key, or a signal) is never sent again: the
    /// refusal is returned as it came, and the command or signal may or may
    /// not have taken effect.
    ///
    /// A connection that fails is closed, marked failed in the route table,
    /// and returned as `Err` without retrying. An `Err` means the request may
    /// or may not have reached its node, as with [`Client::call`].
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        self.call_at(message, Instant::now())
    }

    /// Same as [`GroupClient::call`], evaluating and stamping routing
    /// exception cache entries against monotonic instant `now`.
    pub fn call_at(&mut self, message: Message, now: Instant) -> io::Result<Reply> {
        self.check_seed_cluster()?;
        let pinned = std::mem::take(&mut self.pin_next);
        let routing_key = is_key_bearing(message.kind).then(|| message.key.clone());
        let mut known_partition = self.lookup_partition(routing_key.as_deref(), now);
        let mut current = if !pinned
            && let Some(partition) = known_partition
            && let Some(target) = self.target_for_partition(partition)
        {
            target
        } else {
            self.current_target()
        };
        // Only what is safe to send again over the native wire is kept to be sent again.
        let template = crate::native_safe_to_repeat(&message).then(|| message.clone());
        let mut outgoing = message;
        let mut used_hops = 0u32;
        let mut hop_named_leader = false;
        loop {
            let allow_attach = self.affine
                && (!pinned || used_hops > 0)
                && known_partition
                    .is_some_and(|p| hop_named_leader || self.has_known_target_for(p, current));
            let reply = self.call_target(current, outgoing, known_partition, allow_attach)?;
            if known_partition.is_none() {
                known_partition = self.lookup_partition(routing_key.as_deref(), now);
            }
            if let Some(pos) = reply.position()
                && self.partition_valid(pos.partition)
            {
                self.record_answer(pos.partition, current);
                if let Some(key) = routing_key.as_deref() {
                    let effective = self.effective_key(key);
                    if let Ok(pk) = self.partition_rule.placement_key(&effective) {
                        self.exceptions.refresh_if_present(pk, pos.partition, now);
                    }
                }
            }
            let Reply::Refused(refusal) = &reply else {
                return Ok(reply);
            };
            if refusal.code == RefusalCode::Moved
                && let Some(key) = routing_key.as_deref()
            {
                let effective = self.effective_key(key);
                if let Ok(pk) = self.partition_rule.placement_key(&effective) {
                    match refusal.partition {
                        Some(partition) if self.partition_valid(partition) => {
                            self.exceptions.confirm(pk, partition, now);
                            known_partition = Some(partition);
                        }
                        _ => {
                            self.exceptions.remove(pk);
                            known_partition = None;
                        }
                    }
                }
            }
            let active_partition = refusal
                .partition
                .filter(|&p| self.partition_valid(p))
                .or(known_partition);
            if refusal.code == RefusalCode::NotLeader
                && let Some(p) = active_partition
                && let Some(cur_addr) = self.addr_of(current)
            {
                // Detach only `p` at the node that refused leadership; every
                // other partition's attached connection stays untouched.
                self.drop_attached_if_at(p, cur_addr);
            }
            let Some(next) = self.next_target(current, refusal, active_partition) else {
                return Ok(reply);
            };
            let leader_named = refusal.code == RefusalCode::NotLeader
                && self.next_matches_named_leader(next, refusal, active_partition);
            if refusal.code == RefusalCode::NotLeader
                && let Some(p) = active_partition
            {
                self.drop_attached_if_not_target(p, next);
            }
            // The next request goes where this one should have gone, whether
            // or not this one is sent again.
            self.set_target(next);
            if used_hops >= self.max_hops {
                return Ok(reply);
            }
            let Some(again) = template.as_ref() else {
                return Ok(reply);
            };
            used_hops += 1;
            self.hops += 1;
            current = next;
            known_partition = active_partition;
            hop_named_leader = leader_named;
            outgoing = again.clone();
        }
    }

    #[inline]
    fn partition_valid(&self, partition: PartitionId) -> bool {
        self.known_partitions.is_none_or(|count| partition < count)
    }

    fn lookup_partition(
        &mut self,
        routing_key: Option<&[u8]>,
        now: Instant,
    ) -> Option<PartitionId> {
        let key = routing_key?;
        let effective = self.effective_key(key);
        let pk = self.partition_rule.placement_key(&effective).ok()?;
        if let Some(partition) = self.exceptions.get(pk, now)
            && self.partition_valid(partition)
        {
            return Some(partition);
        }
        self.partitioner.map(|p| p.partition_of(&effective))
    }

    fn check_seed_cluster(&self) -> io::Result<()> {
        if let Some(msg) = &self.seed_cluster_mismatch {
            return Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone()));
        }
        Ok(())
    }

    fn poison_mixed_seeds(&mut self, msg: String) {
        self.seed_cluster_mismatch = Some(msg);
        for slot in &mut self.clients {
            *slot = None;
        }
        self.learned.clear();
        self.attached.clear();
    }

    fn observe_hello(
        &mut self,
        target: HopTarget,
        addr: SocketAddr,
        client: &Client,
    ) -> io::Result<()> {
        self.check_seed_cluster()?;
        let observed_cluster = client.server_hello().and_then(|h| h.cluster_id);
        if let HopTarget::Node(seed_idx) = target
            && seed_idx < self.seed_clusters.len()
        {
            for (other_idx, prev) in self.seed_clusters.iter().enumerate() {
                if other_idx != seed_idx
                    && let Some(prev_cid) = *prev
                    && prev_cid != observed_cluster
                {
                    let fmt_cid = |cid: Option<u64>| {
                        cid.map_or_else(|| "none".to_string(), |v| v.to_string())
                    };
                    let msg = format!(
                        "configured seed nodes belong to different fleets: seed {} ({}) reported \
                         cluster_id {}, seed {} ({}) reported cluster_id {}",
                        other_idx,
                        self.nodes[other_idx],
                        fmt_cid(prev_cid),
                        seed_idx,
                        self.nodes[seed_idx],
                        fmt_cid(observed_cluster),
                    );
                    self.poison_mixed_seeds(msg.clone());
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
            }
            self.seed_clusters[seed_idx] = Some(observed_cluster);
        }

        if let Some(expected) = self.pinned_cluster {
            if observed_cluster != Some(expected) {
                return Err(crate::cluster_mismatch_error(
                    Some(addr),
                    expected,
                    observed_cluster,
                ));
            }
        } else if let Some(cid) = observed_cluster {
            self.pinned_cluster = Some(cid);
        } else if matches!(target, HopTarget::Learned { .. }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("learned server at {addr} reported no cluster_id before fleet pinning"),
            ));
        }

        self.record_addr_affine(addr, client.supports_affine());
        let Some(hello) = client.server_hello() else {
            return Ok(());
        };
        if !self.rule_explicit
            && let Some(rule) = hello.partition_rule
            && rule.validate().is_ok()
            && rule != self.partition_rule
        {
            self.partition_rule = rule;
            self.exceptions.clear();
        }
        if !self.partitions_explicit
            && let Some(count) = hello
                .partitions
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n > 0)
        {
            self.known_partitions = Some(count);
            self.exceptions.retain_below(count);
            self.partition_targets.retain(|&p, _| p < count);
            self.route_partitions.retain(|&p| p < count);
            self.attached.retain(|&p, _| p < count);
            self.attach_backoff.retain(|&(_, p), _| p < count);
        }
        let routing = hello
            .routing
            .or_else(|| self.partitioner.as_ref().map(Partitioner::routing_hash));
        if let (Some(count), Some(routing)) = (self.known_partitions, routing)
            && let Ok(partitioner) =
                Partitioner::with_routing_hash(count, routing).with_rule(self.partition_rule)
        {
            self.partitioner = Some(partitioner);
        }
        Ok(())
    }

    fn current_target(&self) -> HopTarget {
        match self.learned_at {
            Some((addr, node)) => HopTarget::Learned { addr, node },
            None => HopTarget::Node(self.at),
        }
    }

    fn set_target(&mut self, target: HopTarget) {
        match target {
            HopTarget::Node(node) => {
                self.at = node;
                self.learned_at = None;
            }
            HopTarget::Learned { addr, node } => {
                self.learned_at = Some((addr, node));
            }
        }
    }

    fn addr_of(&self, target: HopTarget) -> Option<SocketAddr> {
        target_addr(&self.nodes, target)
    }

    fn node_id_of(&self, target: HopTarget) -> Option<NodeId> {
        if let HopTarget::Learned { node: Some(id), .. } = target
            && id != u16::MAX
        {
            return Some(id);
        }
        let addr = self.addr_of(target)?;
        self.addr_to_node.get(&addr).copied()
    }

    /// Resolves the [`NodeId`]s associated with `addr_str` for `partition`,
    /// checking `target` first and then matching the partition's route leader
    /// and members in `self.routes`.
    fn route_nodes_for_addr(
        &self,
        partition: PartitionId,
        target: HopTarget,
        addr_str: &str,
    ) -> Vec<NodeId> {
        let mut out = Vec::new();
        if let Some(nid) = self.node_id_of(target) {
            out.push(nid);
        }
        if let Some(route) = self.routes.route(partition) {
            if let Some(l) = route.leader()
                && self.routes.address(l) == Some(addr_str)
                && !out.contains(&l)
            {
                out.push(l);
            }
            for &m in route.members() {
                if self.routes.address(m) == Some(addr_str) && !out.contains(&m) {
                    out.push(m);
                }
            }
        }
        out
    }

    fn allows_route_addr(&self, node: Option<NodeId>) -> bool {
        #[cfg(feature = "tls")]
        {
            match &self.tls {
                None => true,
                Some(tls) => tls.learned_name(node).is_some(),
            }
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = node;
            true
        }
    }

    fn allows_learned_addr(&self, node: Option<NodeId>) -> bool {
        self.pinned_cluster.is_some() && self.allows_route_addr(node)
    }

    /// Checks whether `addr` may be stored in [`Routes`] (routable, not barred,
    /// and permitted under TLS naming rules), even before `cluster_id` has been
    /// pinned; actual dialing still goes through [`Self::target_from_addr`],
    /// which requires [`Self::allows_learned_addr`].
    fn route_addr_allowed(&self, addr: SocketAddr, node: Option<NodeId>) -> bool {
        if !is_routable_redirect(addr) {
            return false;
        }
        if self.nodes.contains(&addr) {
            return true;
        }
        if self.barred.contains(&addr) {
            return false;
        }
        let node = node
            .filter(|&n| n != u16::MAX)
            .or_else(|| self.addr_to_node.get(&addr).copied());
        self.allows_route_addr(node)
    }

    /// Resolves a routable `SocketAddr` into a [`HopTarget`], honoring seed
    /// node identity, barred addresses, and TLS trust rules.
    fn target_from_addr(&self, addr: SocketAddr, node: Option<NodeId>) -> Option<HopTarget> {
        if !is_routable_redirect(addr) {
            return None;
        }
        if let Some(idx) = self.nodes.iter().position(|&a| a == addr) {
            return Some(HopTarget::Node(idx));
        }
        if self.barred.contains(&addr) {
            return None;
        }
        let node = node
            .filter(|&n| n != u16::MAX)
            .or_else(|| self.addr_to_node.get(&addr).copied());
        self.allows_learned_addr(node)
            .then_some(HopTarget::Learned { addr, node })
    }

    fn parse_target(&self, text: &str, node: Option<NodeId>) -> Option<HopTarget> {
        let addr = parse_routable_addr(text)?;
        self.target_from_addr(addr, node)
    }

    fn record_node_addr(&mut self, node: NodeId, addr: SocketAddr, overwrite: bool) {
        if node == u16::MAX || !is_routable_redirect(addr) {
            return;
        }
        if !self.addr_to_node.contains_key(&addr) && self.addr_to_node.len() >= MAX_KNOWN_NODES {
            self.addr_to_node.clear();
        }
        if overwrite {
            self.addr_to_node.insert(addr, node);
        } else {
            self.addr_to_node.entry(addr).or_insert(node);
        }
    }

    fn remember_partition(&mut self, partition: PartitionId, target: HopTarget) {
        if !self.partition_targets.contains_key(&partition)
            && self.partition_targets.len() >= MAX_PARTITION_HINTS
        {
            self.partition_targets.clear();
        }
        self.partition_targets.insert(partition, target);
    }

    fn record_answer(&mut self, partition: PartitionId, target: HopTarget) {
        if let Some(addr) = self.addr_of(target) {
            let addr_str = addr.to_string();
            let node = self.node_id_of(target).or_else(|| {
                self.route_nodes_for_addr(partition, target, &addr_str)
                    .into_iter()
                    .next()
            });
            self.routes.answered(partition, node, &addr_str);
        }
        if self.routes.route(partition).is_none() {
            self.remember_partition(partition, target);
        }
    }

    fn target_for_partition(&self, partition: PartitionId) -> Option<HopTarget> {
        if !self.partition_valid(partition) {
            return None;
        }
        if self.routes.route(partition).is_some() {
            return match self.routes.target(partition) {
                Target::Leader(node, addr) | Target::Member(node, addr) => {
                    self.parse_target(addr, Some(node))
                }
                Target::Answered(addr) | Target::Seed(addr) => self.parse_target(addr, None),
                _ => None,
            };
        }
        self.partition_targets.get(&partition).copied()
    }

    /// Rebuilds `entry` keeping only routable, TLS-allowed `USE_CLIENT`
    /// addresses so untrusted or invalid addresses never enter [`Routes`].
    fn sanitize_entry(&self, entry: &Entry) -> Option<Entry> {
        let mut members = Vec::with_capacity(entry.members().len());
        for m in entry.members() {
            let addr = m
                .address(USE_CLIENT)
                .and_then(parse_routable_addr)
                .filter(|&a| self.route_addr_allowed(a, Some(m.node())))
                .and_then(|a| Address::new(USE_CLIENT, &a.to_string()).ok())
                .or_else(|| Address::new(USE_PEER, PLACEHOLDER_ADDR).ok())?;
            members.push(Member::new(m.node(), m.stint(), vec![addr]).ok()?);
        }
        Entry::new(
            entry.partition(),
            entry.count(),
            entry.epoch(),
            entry.view(),
            entry.leader(),
            members,
        )
        .ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_entry(
        &self,
        partition: PartitionId,
        count: u64,
        epoch: u64,
        view: Option<u64>,
        leader: Option<NodeId>,
        leader_addr: Option<&str>,
        raw_members: &[(NodeId, &str)],
        allow_node_index_fallback: bool,
    ) -> Option<Entry> {
        build_entry_with(
            &self.routes,
            &self.nodes,
            partition,
            count,
            epoch,
            view,
            leader,
            leader_addr,
            raw_members,
            allow_node_index_fallback,
            |addr, node| self.route_addr_allowed(addr, node),
        )
    }

    fn entry_from_refusal(&self, partition: PartitionId, refusal: &Refusal) -> Option<Entry> {
        decode_refusal_route_entry_with(
            &self.routes,
            partition,
            refusal,
            &self.nodes,
            |addr, node| self.route_addr_allowed(addr, node),
        )
    }

    fn resolve_node_target(
        &self,
        node: NodeId,
        refusal: &Refusal,
        allow_node_index: bool,
    ) -> Option<HopTarget> {
        if let Some(addr_str) = self.routes.address(node)
            && let Some(target) = self.parse_target(addr_str, Some(node))
        {
            return Some(target);
        }
        if refusal.leader == Some(node)
            && let Some(addr_str) = refusal.route.as_deref().and_then(|r| r.address.as_deref())
            && let Some(target) = self.parse_target(addr_str, Some(node))
        {
            return Some(target);
        }
        if allow_node_index
            && let Some(&addr) = self.nodes.get(usize::from(node))
            && is_routable_redirect(addr)
        {
            return Some(HopTarget::Node(usize::from(node)));
        }
        None
    }

    fn next_target(
        &mut self,
        current: HopTarget,
        refusal: &Refusal,
        active_partition: Option<PartitionId>,
    ) -> Option<HopTarget> {
        let current_addr = self.addr_of(current);
        match refusal.code {
            RefusalCode::NotLeader => {
                let own = refusal.route.as_deref().is_some_and(|r| r.own);
                // Fill gaps only before `Routes::refused` evaluates rank/own
                // rules; authoritative overwrites happen below after acceptance.
                if let Some(rt) = refusal.route.as_deref() {
                    for (node, addr_str) in &rt.members {
                        if let Some(addr) = parse_routable_addr(addr_str)
                            && self.target_from_addr(addr, Some(*node)).is_some()
                        {
                            self.record_node_addr(*node, addr, false);
                        }
                    }
                    if let (Some(leader), Some(addr_str)) = (refusal.leader, rt.address.as_deref())
                        && let Some(addr) = parse_routable_addr(addr_str)
                        && self.target_from_addr(addr, Some(leader)).is_some()
                    {
                        self.record_node_addr(leader, addr, false);
                    }
                }
                let from_node = self
                    .node_id_of(current)
                    .or_else(|| {
                        if refusal.route.is_none()
                            && self.nodes.len() > 1
                            && let HopTarget::Node(idx) = current
                        {
                            u16::try_from(idx).ok().filter(|&n| n != u16::MAX)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(u16::MAX);
                let field_addr_target = refusal
                    .route
                    .as_deref()
                    .and_then(|rt| rt.address.as_deref())
                    .and_then(|s| self.parse_target(s, refusal.leader));
                let legacy_leader_target = refusal
                    .leader
                    .map(usize::from)
                    .filter(|&i| i < self.nodes.len())
                    .map(HopTarget::Node);

                if let Some(p) = active_partition
                    && self.partition_valid(p)
                    && p < MAX_PARTITIONS
                    && (self.route_partitions.contains(&p)
                        || self.route_partitions.len() < MAX_ROUTE_PARTITIONS)
                {
                    let entry = self.entry_from_refusal(p, refusal);
                    let addr_text = current_addr.map_or_else(String::new, |a| a.to_string());
                    let applied = apply_refusal_entry_to_routes(
                        &mut self.routes,
                        p,
                        from_node,
                        &addr_text,
                        entry,
                        own,
                    );
                    if applied.applied {
                        if let Some(ref e) = applied.entry {
                            for m in e.members() {
                                if let Some(addr_str) = m.address(USE_CLIENT)
                                    && let Some(addr) = parse_routable_addr(addr_str)
                                {
                                    let overwrite = own
                                        && applied.accepted
                                        && self.routes.address(m.node()) == Some(addr_str);
                                    self.record_node_addr(m.node(), addr, overwrite);
                                }
                            }
                        }
                        if self.routes.route(p).is_some() {
                            self.route_partitions.insert(p);
                            self.partition_targets.remove(&p);
                        }
                        let allow_index = refusal
                            .route
                            .as_deref()
                            .is_none_or(|rt| rt.members.is_empty());
                        let mut target = applied
                            .preferred
                            .and_then(|n| self.resolve_node_target(n, refusal, allow_index))
                            .filter(|&t| target_addr(&self.nodes, t) != current_addr);
                        if target.is_none() && self.routes.route(p).is_some() {
                            target = match self.routes.target(p) {
                                Target::Leader(n, a) | Target::Member(n, a) => {
                                    self.parse_target(a, Some(n))
                                }
                                Target::Answered(a) | Target::Seed(a) => self.parse_target(a, None),
                                _ => None,
                            }
                            .filter(|&t| target_addr(&self.nodes, t) != current_addr);
                        }
                        if target.is_none() {
                            target = field_addr_target
                                .or_else(|| allow_index.then_some(legacy_leader_target).flatten())
                                .filter(|&t| target_addr(&self.nodes, t) != current_addr);
                        }
                        return target;
                    }
                }

                let target = field_addr_target.or(legacy_leader_target);
                if let Some(p) = refusal.partition {
                    if let Some(t) = target {
                        self.remember_partition(p, t);
                    } else if self
                        .partition_targets
                        .get(&p)
                        .and_then(|&t| target_addr(&self.nodes, t))
                        == current_addr
                    {
                        self.partition_targets.remove(&p);
                    }
                }
                target.filter(|&t| target_addr(&self.nodes, t) != current_addr)
            }
            RefusalCode::Moved => {
                if let Some(p) = refusal.partition
                    && self.partition_valid(p)
                    && let Some(hint) = self.target_for_partition(p)
                {
                    if target_addr(&self.nodes, hint) != current_addr {
                        return Some(hint);
                    }
                    self.partition_targets.remove(&p);
                    if self.routes.route(p).is_some()
                        && let Some(addr) = current_addr
                    {
                        let addr_str = addr.to_string();
                        let nodes = self.route_nodes_for_addr(p, current, &addr_str);
                        if nodes.is_empty() {
                            let _ = self.routes.refused(p, u16::MAX, &addr_str, None, false);
                        } else {
                            for nid in nodes {
                                let _ = self.routes.refused(p, nid, &addr_str, None, false);
                            }
                        }
                        if let Some(alt) = self.target_for_partition(p)
                            && target_addr(&self.nodes, alt) != current_addr
                        {
                            return Some(alt);
                        }
                    }
                }
                if self.nodes.is_empty() {
                    return None;
                }
                match current {
                    HopTarget::Node(idx) if self.nodes.len() > 1 => {
                        Some(HopTarget::Node((idx + 1) % self.nodes.len()))
                    }
                    HopTarget::Node(_) => None,
                    HopTarget::Learned { .. } => {
                        let candidate = HopTarget::Node(self.at % self.nodes.len());
                        if target_addr(&self.nodes, candidate) != current_addr {
                            Some(candidate)
                        } else if self.nodes.len() > 1 {
                            Some(HopTarget::Node((self.at + 1) % self.nodes.len()))
                        } else {
                            None
                        }
                    }
                }
            }
            _ => None,
        }
    }

    fn client_at_addr(
        &mut self,
        addr: SocketAddr,
        node: Option<NodeId>,
    ) -> io::Result<&mut Client> {
        #[cfg(feature = "tls")]
        let reuse = self
            .learned
            .get(&addr)
            .is_some_and(|entry| self.tls.is_none() || entry.verified_node == node);
        #[cfg(not(feature = "tls"))]
        let reuse = self.learned.contains_key(&addr);

        if !reuse {
            self.learned.remove(&addr);
            let mut client = self.connect_learned(addr, node)?;
            client.set_read_timeout(self.read_timeout)?;
            self.observe_hello(HopTarget::Learned { addr, node }, addr, &client)?;
            if self.learned.len() >= MAX_LEARNED
                && let Some(&evict) = self.learned.keys().next()
            {
                self.learned.remove(&evict);
            }
            self.learned.insert(
                addr,
                LearnedClient {
                    client,
                    #[cfg(feature = "tls")]
                    verified_node: node,
                },
            );
        }
        self.learned
            .get_mut(&addr)
            .map(|entry| &mut entry.client)
            .ok_or_else(|| io::Error::other("the connection was just made"))
    }

    fn connect_learned(&self, addr: SocketAddr, node: Option<NodeId>) -> io::Result<Client> {
        let config = self.config.clone();
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            let Some(name) = tls.learned_name(node) else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("learned redirect address {addr} is outside TLS trust rules"),
                ));
            };
            let deadline = Instant::now().checked_add(self.connect_timeout);
            let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
            return Client::over_tls(stream, name, tls.settings.clone(), config, deadline);
        }
        #[cfg(not(feature = "tls"))]
        let _ = node;
        let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
        Client::plain(stream, config, self.connect_timeout)
    }

    fn record_failure(
        &mut self,
        target: HopTarget,
        known_partition: Option<PartitionId>,
        bar_learned: bool,
    ) {
        let Some(addr) = self.addr_of(target) else {
            return;
        };
        let addr_str = addr.to_string();
        self.partition_targets
            .retain(|_, v| target_addr(&self.nodes, *v) != Some(addr));
        let mut partitions: Vec<PartitionId> = self.route_partitions.iter().copied().collect();
        if let Some(p) = known_partition
            && !self.route_partitions.contains(&p)
        {
            partitions.push(p);
        }
        for p in partitions {
            let nodes = self.route_nodes_for_addr(p, target, &addr_str);
            for nid in nodes {
                self.routes.failed(p, Some(nid), &addr_str);
            }
        }
        // Also advance past `addr` if it was the last-answered fallback or
        // current seed in turn.
        self.routes.failed(0, None, &addr_str);
        if bar_learned && matches!(target, HopTarget::Learned { .. }) {
            self.routes.bar(&addr_str);
            if self.barred.len() < MAX_KNOWN_NODES {
                self.barred.insert(addr);
            }
        }
    }

    fn call_target(
        &mut self,
        target: HopTarget,
        message: Message,
        known_partition: Option<PartitionId>,
        allow_attach: bool,
    ) -> io::Result<Reply> {
        if allow_attach && let Some(partition) = known_partition {
            return self.call_attached(partition, target, message);
        }
        self.call_ordinary(target, message, known_partition)
    }

    fn call_ordinary(
        &mut self,
        target: HopTarget,
        message: Message,
        known_partition: Option<PartitionId>,
    ) -> io::Result<Reply> {
        if self.affine {
            self.drop_idle_closed_ordinary(target);
        }
        let retry_msg =
            (self.affine && self.ordinary_is_near_idle(target)).then(|| message.clone());
        let result = match target {
            HopTarget::Node(node) => self.client(node).and_then(|client| client.call(message)),
            HopTarget::Learned { addr, node } => self
                .client_at_addr(addr, node)
                .and_then(|client| client.call(message)),
        };
        match result {
            Ok(reply) => Ok(reply),
            Err(err) => {
                let waiting_zero = self.ordinary_waiting_zero(target);
                if self.affine
                    && is_idle_goaway(&err)
                    && waiting_zero
                    && let Some(retry) = retry_msg
                {
                    self.drop_ordinary_conn(target);
                    let second = match target {
                        HopTarget::Node(node) => {
                            self.client(node).and_then(|client| client.call(retry))
                        }
                        HopTarget::Learned { addr, node } => self
                            .client_at_addr(addr, node)
                            .and_then(|client| client.call(retry)),
                    };
                    if let Err(ref err2) = second {
                        self.handle_target_error(target, known_partition, err2);
                    }
                    return second;
                }
                self.handle_target_error(target, known_partition, &err);
                Err(err)
            }
        }
    }

    fn call_attached(
        &mut self,
        partition: PartitionId,
        target: HopTarget,
        message: Message,
    ) -> io::Result<Reply> {
        // Pre-check against the strictest possible attached ceiling before
        // dialing a lazy attach connection so obviously oversized requests go
        // straight over ordinary without opening an unused partition socket.
        let ceiling = self
            .config
            .limits
            .max_frame
            .min(zr_wire::frame::ATTACHED_MAX_FRAME);
        let pre_req = if message.kind == Kind::Unsubscribe {
            message.request
        } else {
            1
        };
        if !message_fits_frame(&message, &[], false, ceiling, pre_req) {
            return self.call_ordinary(target, message, Some(partition));
        }
        self.send_on_prepared_attached(partition, target, message, true)
    }

    /// Prepares `partition`'s attached connection at `target` and sends
    /// `message`, falling back to ordinary if attachment is unavailable or the
    /// exact encoded frame exceeds `conn.limits().max_frame`. When
    /// `allow_idle_retry` is true, retries once on a server idle-timeout
    /// `GOAWAY`.
    fn send_on_prepared_attached(
        &mut self,
        partition: PartitionId,
        target: HopTarget,
        message: Message,
        allow_idle_retry: bool,
    ) -> io::Result<Reply> {
        match self.prepare_attached(partition, target) {
            Ok(AttachReady::Attached) => {}
            Ok(AttachReady::UseOrdinary) => {
                return self.call_ordinary(target, message, Some(partition));
            }
            Err(err) => {
                self.handle_target_error(target, Some(partition), &err);
                return Err(err);
            }
        }

        let (fits, retry_msg, attached_p) = {
            let Some(entry) = self.attached.get(&partition) else {
                return self.call_ordinary(target, message, Some(partition));
            };
            let req_id = if message.kind == Kind::Unsubscribe {
                message.request
            } else {
                entry.client.next_request()
            };
            let fits = message_fits_frame(
                &message,
                &[],
                entry.client.supports_promises(),
                entry.client.limits().max_frame,
                req_id,
            );
            let retry_msg =
                (allow_idle_retry && fits && entry.client.near_idle()).then(|| message.clone());
            let attached_p = entry.client.attached_partition();
            (fits, retry_msg, attached_p)
        };
        if !fits {
            return self.call_ordinary(target, message, Some(partition));
        }

        let outcome = match self.attached.get_mut(&partition) {
            Some(entry) => entry.client.call(message),
            None => return self.call_ordinary(target, message, Some(partition)),
        };
        match outcome {
            Ok(reply) => {
                if attached_p == Some(partition)
                    && reply
                        .position()
                        .is_some_and(|pos| pos.partition != partition)
                {
                    self.misrouted += 1;
                }
                Ok(reply)
            }
            Err(err) => {
                let waiting_zero = self
                    .attached
                    .get(&partition)
                    .is_some_and(|entry| entry.client.waiting() == 0);
                let should_retry_idle =
                    allow_idle_retry && is_idle_goaway(&err) && waiting_zero && retry_msg.is_some();
                self.attached.remove(&partition);

                if should_retry_idle && let Some(retry) = retry_msg {
                    return self.send_on_prepared_attached(partition, target, retry, false);
                }

                if is_partition_only_goaway(&err) {
                    self.record_partition_only_failure(partition, target);
                } else {
                    self.handle_target_error(target, Some(partition), &err);
                }
                Err(err)
            }
        }
    }

    fn record_partition_only_failure(&mut self, partition: PartitionId, target: HopTarget) {
        let Some(addr) = self.addr_of(target) else {
            return;
        };
        self.record_attach_backoff(addr, partition);
        if self
            .partition_targets
            .get(&partition)
            .and_then(|&t| self.addr_of(t))
            == Some(addr)
        {
            self.partition_targets.remove(&partition);
        }
        let addr_str = addr.to_string();
        for nid in self.route_nodes_for_addr(partition, target, &addr_str) {
            self.routes.failed(partition, Some(nid), &addr_str);
        }
    }

    /// Ensures `self.attached[partition]` holds a live attached connection at
    /// `target`, or signals fallback to `target`'s ordinary connection.
    fn prepare_attached(
        &mut self,
        partition: PartitionId,
        target: HopTarget,
    ) -> io::Result<AttachReady> {
        let Some(addr) = self.addr_of(target) else {
            return Ok(AttachReady::UseOrdinary);
        };
        let tls_on = self.tls_enabled();
        let drop_existing = match self.attached.get_mut(&partition) {
            Some(entry) if entry.matches_target(addr, target, tls_on) => {
                if (entry.client.is_idle_clean() && entry.client.probe_idle_closed())
                    || (entry.client.is_over() && entry.client.waiting() == 0)
                {
                    true
                } else {
                    return Ok(AttachReady::Attached);
                }
            }
            Some(_) => true,
            None => false,
        };
        if drop_existing {
            self.attached.remove(&partition);
        }
        if self.addr_supports_affine.get(&addr) == Some(&false) {
            return Ok(AttachReady::UseOrdinary);
        }
        let now = Instant::now();
        if self
            .attach_backoff
            .get(&(addr, partition))
            .is_some_and(|entry| now.saturating_duration_since(entry.since) < entry.backoff)
        {
            return Ok(AttachReady::UseOrdinary);
        }
        if !self.attached.contains_key(&partition) && self.attached.len() >= MAX_ATTACHED_PARTITIONS
        {
            return Ok(AttachReady::UseOrdinary);
        }
        let mut conn = self.dial_target(target)?;
        conn.set_read_timeout(self.read_timeout)?;
        self.observe_hello(target, addr, &conn)?;
        if !conn.supports_affine() {
            self.install_ordinary_if_absent(target, conn);
            return Ok(AttachReady::UseOrdinary);
        }
        match conn.attach(partition) {
            Ok(attached) if attached.is_ok() => {
                self.attach_backoff.remove(&(addr, partition));
                #[cfg(feature = "tls")]
                let verified_node = match target {
                    HopTarget::Node(_) => None,
                    HopTarget::Learned { node, .. } => node,
                };
                self.attached.insert(
                    partition,
                    AttachedConn {
                        addr,
                        client: Box::new(conn),
                        #[cfg(feature = "tls")]
                        verified_node,
                    },
                );
                Ok(AttachReady::Attached)
            }
            Ok(_) => {
                self.record_attach_backoff(addr, partition);
                self.install_ordinary_if_absent(target, conn);
                Ok(AttachReady::UseOrdinary)
            }
            Err(err) => {
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied
                ) {
                    return Err(err);
                }
                self.record_attach_backoff(addr, partition);
                Ok(AttachReady::UseOrdinary)
            }
        }
    }

    fn dial_target(&self, target: HopTarget) -> io::Result<Client> {
        match target {
            HopTarget::Node(node) => {
                if node >= self.nodes.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("the group has no node {node}"),
                    ));
                }
                self.connect(node)
            }
            HopTarget::Learned { addr, node } => self.connect_learned(addr, node),
        }
    }

    fn install_ordinary_if_absent(&mut self, target: HopTarget, client: Client) {
        match target {
            HopTarget::Node(node) => {
                if let Some(slot) = self.clients.get_mut(node)
                    && slot.is_none()
                {
                    *slot = Some(client);
                }
            }
            HopTarget::Learned { addr, node } => {
                #[cfg(feature = "tls")]
                let already_matching = self
                    .learned
                    .get(&addr)
                    .is_some_and(|entry| self.tls.is_none() || entry.verified_node == node);
                #[cfg(not(feature = "tls"))]
                let already_matching = {
                    let _ = node;
                    self.learned.contains_key(&addr)
                };
                if !already_matching {
                    self.learned.remove(&addr);
                    if self.learned.len() >= MAX_LEARNED
                        && let Some(&evict) = self.learned.keys().next()
                    {
                        self.learned.remove(&evict);
                    }
                    self.learned.insert(
                        addr,
                        LearnedClient {
                            client,
                            #[cfg(feature = "tls")]
                            verified_node: node,
                        },
                    );
                }
            }
        }
    }

    fn handle_target_error(
        &mut self,
        target: HopTarget,
        known_partition: Option<PartitionId>,
        err: &io::Error,
    ) {
        match target {
            HopTarget::Node(node) => {
                if let Some(slot) = self.clients.get_mut(node) {
                    *slot = None;
                }
                self.record_failure(target, known_partition, false);
                if self.at == node {
                    self.at = (node + 1) % self.nodes.len().max(1);
                }
            }
            HopTarget::Learned { addr, .. } => {
                self.learned.remove(&addr);
                let bar = err.kind() == io::ErrorKind::InvalidData
                    || err.kind() == io::ErrorKind::PermissionDenied;
                if bar {
                    self.drop_attached_at(addr);
                }
                self.record_failure(target, known_partition, bar);
                if self.learned_at.is_some_and(|(a, _)| a == addr) {
                    self.learned_at = None;
                }
            }
        }
    }

    fn drop_idle_closed_ordinary(&mut self, target: HopTarget) {
        match target {
            HopTarget::Node(node) => {
                let stale = self
                    .clients
                    .get_mut(node)
                    .and_then(Option::as_mut)
                    .is_some_and(|client| client.is_idle_clean() && client.probe_idle_closed());
                if stale {
                    self.clients[node] = None;
                }
            }
            HopTarget::Learned { addr, .. } => {
                let stale = self.learned.get_mut(&addr).is_some_and(|entry| {
                    entry.client.is_idle_clean() && entry.client.probe_idle_closed()
                });
                if stale {
                    self.learned.remove(&addr);
                }
            }
        }
    }

    fn drop_ordinary_conn(&mut self, target: HopTarget) {
        match target {
            HopTarget::Node(node) => {
                if let Some(slot) = self.clients.get_mut(node) {
                    *slot = None;
                }
            }
            HopTarget::Learned { addr, .. } => {
                self.learned.remove(&addr);
            }
        }
    }

    fn ordinary_is_near_idle(&self, target: HopTarget) -> bool {
        match target {
            HopTarget::Node(node) => self
                .clients
                .get(node)
                .and_then(Option::as_ref)
                .is_some_and(Client::near_idle),
            HopTarget::Learned { addr, .. } => self
                .learned
                .get(&addr)
                .is_some_and(|entry| entry.client.near_idle()),
        }
    }

    fn ordinary_waiting_zero(&self, target: HopTarget) -> bool {
        match target {
            HopTarget::Node(node) => self
                .clients
                .get(node)
                .and_then(Option::as_ref)
                .is_none_or(|c| c.waiting() == 0),
            HopTarget::Learned { addr, .. } => self
                .learned
                .get(&addr)
                .is_none_or(|entry| entry.client.waiting() == 0),
        }
    }

    fn tls_enabled(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.is_some()
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }

    fn has_known_target_for(&self, partition: PartitionId, target: HopTarget) -> bool {
        let Some(addr) = self.addr_of(target) else {
            return false;
        };
        if self
            .attached
            .get(&partition)
            .is_some_and(|e| e.matches_target(addr, target, self.tls_enabled()))
        {
            return true;
        }
        if self.routes.route(partition).is_some() {
            return matches!(
                self.routes.target(partition),
                Target::Leader(_, a) if parse_routable_addr(a) == Some(addr)
            );
        }
        self.partition_targets
            .get(&partition)
            .and_then(|&t| self.addr_of(t))
            == Some(addr)
    }

    fn next_matches_named_leader(
        &self,
        next: HopTarget,
        refusal: &Refusal,
        active_partition: Option<PartitionId>,
    ) -> bool {
        let Some(next_addr) = self.addr_of(next) else {
            return false;
        };
        if let Some(p) = active_partition
            && self.routes.route(p).is_some()
            && matches!(
                self.routes.target(p),
                Target::Leader(_, a) if parse_routable_addr(a) == Some(next_addr)
            )
        {
            return true;
        }
        if let Some(addr_str) = refusal.route.as_deref().and_then(|r| r.address.as_deref())
            && parse_routable_addr(addr_str) == Some(next_addr)
        {
            return true;
        }
        if let Some(leader) = refusal.leader {
            let allow_index = refusal
                .route
                .as_deref()
                .is_none_or(|rt| rt.members.is_empty());
            if self
                .resolve_node_target(leader, refusal, allow_index)
                .and_then(|t| self.addr_of(t))
                == Some(next_addr)
            {
                return true;
            }
        }
        false
    }

    fn drop_attached_if_at(&mut self, partition: PartitionId, addr: SocketAddr) {
        if self
            .attached
            .get(&partition)
            .is_some_and(|e| e.addr == addr)
        {
            self.attached.remove(&partition);
        }
    }

    fn drop_attached_if_not_target(&mut self, partition: PartitionId, target: HopTarget) {
        let Some(addr) = self.addr_of(target) else {
            return;
        };
        let tls_on = self.tls_enabled();
        if self
            .attached
            .get(&partition)
            .is_some_and(|e| !e.matches_target(addr, target, tls_on))
        {
            self.attached.remove(&partition);
        }
    }

    fn drop_attached_at(&mut self, addr: SocketAddr) {
        self.attached.retain(|_, entry| entry.addr != addr);
    }

    fn record_attach_backoff(&mut self, addr: SocketAddr, partition: PartitionId) {
        let now = Instant::now();
        let key = (addr, partition);
        if !self.attach_backoff.contains_key(&key)
            && self.attach_backoff.len() >= MAX_ATTACH_BACKOFF_ENTRIES
        {
            self.attach_backoff
                .retain(|_, entry| now.saturating_duration_since(entry.since) < entry.backoff);
            if self.attach_backoff.len() >= MAX_ATTACH_BACKOFF_ENTRIES {
                self.attach_backoff.clear();
            }
        }
        let next = match self.attach_backoff.get(&key) {
            None => self.attach_backoff_initial,
            Some(prev) => prev.backoff.saturating_mul(2).min(self.attach_backoff_max),
        };
        self.attach_backoff.insert(
            key,
            AttachBackoff {
                since: now,
                backoff: next,
            },
        );
    }

    fn record_addr_affine(&mut self, addr: SocketAddr, supports: bool) {
        if !self.addr_supports_affine.contains_key(&addr)
            && self.addr_supports_affine.len() >= MAX_KNOWN_NODES
        {
            self.addr_supports_affine.clear();
        }
        self.addr_supports_affine.insert(addr, supports);
    }

    /// Stores a blob over an ordinary node connection (never over an attached
    /// connection) and waits for the reply: `BlobStored` or a refusal.
    pub fn store_blob(&mut self, bytes: &[u8]) -> io::Result<Reply> {
        self.check_seed_cluster()?;
        let _ = std::mem::take(&mut self.pin_next);
        let target = self.current_target();
        if self.affine {
            self.drop_idle_closed_ordinary(target);
        }
        let near_idle = self.affine && self.ordinary_is_near_idle(target);
        let result = match target {
            HopTarget::Node(node) => self.client(node).and_then(|c| c.store_blob(bytes)),
            HopTarget::Learned { addr, node } => self
                .client_at_addr(addr, node)
                .and_then(|c| c.store_blob(bytes)),
        };
        match result {
            Ok(reply) => Ok(reply),
            Err(err) => {
                if near_idle && is_idle_goaway(&err) && self.ordinary_waiting_zero(target) {
                    self.drop_ordinary_conn(target);
                    let second = match target {
                        HopTarget::Node(node) => {
                            self.client(node).and_then(|c| c.store_blob(bytes))
                        }
                        HopTarget::Learned { addr, node } => self
                            .client_at_addr(addr, node)
                            .and_then(|c| c.store_blob(bytes)),
                    };
                    if let Err(ref err2) = second {
                        self.handle_target_error(target, None, err2);
                    }
                    return second;
                }
                self.handle_target_error(target, None, &err);
                Err(err)
            }
        }
    }

    /// Loads a stored blob over an ordinary node connection (never over an
    /// attached connection) and waits for the reply: `Blob` or a refusal.
    pub fn load_blob(&mut self, blob: &BlobRef) -> io::Result<Reply> {
        self.check_seed_cluster()?;
        let _ = std::mem::take(&mut self.pin_next);
        let target = self.current_target();
        if self.affine {
            self.drop_idle_closed_ordinary(target);
        }
        let near_idle = self.affine && self.ordinary_is_near_idle(target);
        let result = match target {
            HopTarget::Node(node) => self.client(node).and_then(|c| c.load_blob(blob)),
            HopTarget::Learned { addr, node } => self
                .client_at_addr(addr, node)
                .and_then(|c| c.load_blob(blob)),
        };
        match result {
            Ok(reply) => Ok(reply),
            Err(err) => {
                if near_idle && is_idle_goaway(&err) && self.ordinary_waiting_zero(target) {
                    self.drop_ordinary_conn(target);
                    let second = match target {
                        HopTarget::Node(node) => self.client(node).and_then(|c| c.load_blob(blob)),
                        HopTarget::Learned { addr, node } => self
                            .client_at_addr(addr, node)
                            .and_then(|c| c.load_blob(blob)),
                    };
                    if let Err(ref err2) = second {
                        self.handle_target_error(target, None, err2);
                    }
                    return second;
                }
                self.handle_target_error(target, None, &err);
                Err(err)
            }
        }
    }

    /// Sends a command with an idempotency key of the client's making, and
    /// waits for its reply: `Accepted`, `Withheld`, `Rejected` or a refusal.
    pub fn command(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        let idem = self.new_key();
        self.command_idem(name, key, payload, idem)
    }

    /// Sends a command with the caller's idempotency key, and waits for its
    /// reply. Sending it again with the same key, after an `Err` or a
    /// refusal, carries it out at most once.
    pub fn command_idem(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        idem: IdemKey,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload).with_idem(idem))
    }

    /// Sends a query and waits for its reply: `Answer` or a refusal.
    pub fn query(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::query(0, name, key, payload))
    }

    /// An idempotency key no other command of this client has, and no
    /// other client's, but by a chance of one in 2^64.
    pub fn new_key(&mut self) -> IdemKey {
        self.next_key = self.next_key.wrapping_add(1);
        IdemKey((u128::from(self.key_base) << 64) | u128::from(self.next_key))
    }
}

/// Whether `error` is a server idle-timeout `GOAWAY(ShuttingDown)` closing an
/// idle connection before reading any newly sent frame.
fn is_idle_goaway(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClientError>()),
        Some(ClientError::GoneAway {
            code: RefusalCode::ShuttingDown,
            detail,
        }) if detail.contains("idle")
    )
}

/// Whether `error` is a per-partition resident closure (`Stopped` or
/// `Overloaded`) that does not imply the entire node is unreachable.
fn is_partition_only_goaway(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClientError>()),
        Some(ClientError::GoneAway {
            code: RefusalCode::Stopped | RefusalCode::Overloaded,
            ..
        })
    )
}

/// Returns whether `message` (with `default_cred` stamped if
/// `message.credential` is empty and `request_id` assigned when
/// `message.kind != Kind::Unsubscribe`) fits inside a `MESSAGE` frame of at
/// most `max_frame` bytes.
fn message_fits_frame(
    message: &Message,
    default_cred: &[u8],
    promised: bool,
    max_frame: usize,
    request_id: RequestId,
) -> bool {
    let cred_len = if message.credential.is_empty() {
        default_cred.len()
    } else {
        message.credential.len()
    };
    let raw_min = 1usize
        .saturating_add(message.name.len())
        .saturating_add(message.key.len())
        .saturating_add(cred_len)
        .saturating_add(message.payload.len());
    if raw_min > max_frame {
        return false;
    }
    let upper = 1usize.saturating_add(zr_gateway::codec::max_message_len(
        message.name.len(),
        message.key.len(),
        cred_len,
        message.payload.len(),
    ));
    if upper <= max_frame {
        return true;
    }
    let exact_body = exact_message_body_len(message, default_cred, promised, request_id);
    exact_body.saturating_add(1) <= max_frame
}

fn exact_message_body_len(
    message: &Message,
    default_cred: &[u8],
    promised: bool,
    request_id: RequestId,
) -> usize {
    let mut buf = Vec::new();
    let mut target = message.clone();
    if target.kind != Kind::Unsubscribe {
        target.request = request_id;
    }
    if target.credential.is_empty() && !default_cred.is_empty() {
        target.credential = Bytes::copy_from_slice(default_cred);
    }
    if promised {
        zr_gateway::codec::encode_message_promised(&target, &mut buf);
    } else {
        zr_gateway::codec::encode_message(&target, &mut buf);
    }
    buf.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_slot_memory_budget() {
        assert_eq!(DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES, 65_536);
        assert_eq!(DEFAULT_EXCEPTION_CACHE_TTL, Duration::from_secs(600));
        // Slot plus ~8 bytes of open-addressing bucket overhead stays around 64 B.
        assert!(std::mem::size_of::<CacheSlot>() <= 64);

        let cache = ExceptionCache::new(
            DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES,
            DEFAULT_EXCEPTION_CACHE_TTL,
        );
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.slots.capacity(), 0);
        assert_eq!(cache.buckets.capacity(), 0);
    }

    #[test]
    fn ttl_expiry_and_confirmation_refresh_without_read_extension() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(600);
        let mut cache = ExceptionCache::new(16, ttl);
        cache.confirm(b"tenant/a", 4, t0);

        // Pure read midway through TTL does NOT extend confirmed_at.
        let t_mid = t0 + Duration::from_secs(400);
        assert_eq!(cache.get(b"tenant/a", t_mid), Some(4));
        assert_eq!(
            cache.peek(b"tenant/a", t0 + Duration::from_secs(599)),
            Some(4)
        );
        // At exact TTL boundary from t0, entry expires and is lazily removed.
        assert_eq!(cache.get(b"tenant/a", t0 + ttl), None);
        assert_eq!(cache.len(), 0);

        // Confirmation refresh DOES extend confirmed_at; never inserts uncached keys.
        cache.confirm(b"tenant/b", 2, t0);
        cache.refresh_if_present(b"tenant/uncached", 9, t_mid);
        assert_eq!(cache.len(), 1);
        cache.refresh_if_present(b"tenant/b", 2, t_mid);
        assert_eq!(cache.get(b"tenant/b", t0 + ttl), Some(2));
        assert_eq!(cache.get(b"tenant/b", t_mid + ttl), None);
        assert_eq!(cache.len(), 0);

        // Refreshing an expired entry evicts it rather than resurrecting it.
        cache.confirm(b"tenant/c", 6, t0);
        cache.refresh_if_present(b"tenant/c", 6, t0 + ttl);
        assert_eq!(cache.peek(b"tenant/c", t0 + ttl), None);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn clock_safety_duration_max_and_earlier_instant() {
        let base = Instant::now();
        let later = base + Duration::from_secs(10);

        // Duration::MAX never panics or overflows Instant::checked_add.
        let mut forever = ExceptionCache::new(8, Duration::MAX);
        forever.confirm(b"k", 3, base);
        assert_eq!(forever.get(b"k", later), Some(3));

        // Non-monotonic instant earlier than confirmed_at saturates to zero elapsed.
        let mut bounded = ExceptionCache::new(8, Duration::from_secs(5));
        bounded.confirm(b"k", 5, later);
        assert_eq!(bounded.get(b"k", base), Some(5));

        // Shrinking TTL expires older entries immediately without rewriting slots.
        bounded.set_ttl(Duration::from_secs(2));
        assert_eq!(bounded.peek(b"k", later + Duration::from_secs(2)), None);
        assert_eq!(bounded.get(b"k", later + Duration::from_secs(2)), None);
    }

    #[test]
    fn lru_eviction_cap_shrink_and_disabled_modes() {
        let now = Instant::now();
        let mut cache = ExceptionCache::new(3, Duration::from_secs(60));
        cache.confirm(b"k1", 1, now);
        cache.confirm(b"k2", 2, now);
        cache.confirm(b"k3", 3, now);
        // Touch k1 so k2 becomes least-recently-used.
        assert_eq!(cache.get(b"k1", now), Some(1));
        cache.confirm(b"k4", 4, now);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.peek(b"k2", now), None);
        assert_eq!(cache.peek(b"k1", now), Some(1));
        assert_eq!(cache.peek(b"k3", now), Some(3));
        assert_eq!(cache.peek(b"k4", now), Some(4));

        // Shrinking max_entries evicts LRU entries immediately.
        cache.set_max_entries(1);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.peek(b"k4", now), Some(4));

        // Disabling via max_entries == 0 clears storage and ignores inserts.
        cache.set_max_entries(0);
        assert_eq!(cache.len(), 0);
        cache.confirm(b"k5", 5, now);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.get(b"k5", now), None);

        // Disabling via ttl == Duration::ZERO clears storage and ignores inserts.
        cache.set_max_entries(10);
        cache.confirm(b"k5", 5, now);
        assert_eq!(cache.len(), 1);
        cache.set_ttl(Duration::ZERO);
        assert_eq!(cache.len(), 0);
        cache.confirm(b"k6", 6, now);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn heavy_churn_backward_shift_delete_retain_and_compaction() {
        let now = Instant::now();
        let mut cache = ExceptionCache::new(128, Duration::from_secs(60));
        for i in 0u32..512 {
            let key = format!("scope-{i:04}");
            cache.confirm(key.as_bytes(), i % 16, now);
            assert!(cache.len() <= 128);
        }
        assert_eq!(cache.len(), 128);
        // Latest 128 keys are retained.
        for i in 0u32..384 {
            let key = format!("scope-{i:04}");
            assert_eq!(cache.peek(key.as_bytes(), now), None);
        }
        for i in 384u32..512 {
            let key = format!("scope-{i:04}");
            assert_eq!(cache.peek(key.as_bytes(), now), Some(i % 16));
        }

        // Update existing entry in place (stale Moved -> new partition).
        cache.confirm(b"scope-0400", 15, now);
        assert_eq!(cache.peek(b"scope-0400", now), Some(15));

        // Retain only partitions < 4 and verify compaction drops slot bloat.
        cache.retain_below(4);
        for i in 384u32..512 {
            let key = format!("scope-{i:04}");
            let p = if i == 400 { 15 } else { i % 16 };
            let expected = (p < 4).then_some(p);
            assert_eq!(cache.peek(key.as_bytes(), now), expected);
        }

        // Removing remaining keys returns len to 0 and clears sparse backing vectors.
        for i in 384u32..512 {
            let key = format!("scope-{i:04}");
            let _ = cache.remove(key.as_bytes());
        }
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.head, NONE);
        assert_eq!(cache.tail, NONE);
    }

    #[test]
    fn record_members_and_update_route_enforce_rank_and_sanitize_addresses() {
        let seed: SocketAddr = "127.0.0.1:7000".parse().unwrap();
        let mut group = GroupClient::new(vec![seed]);
        group.set_partitions(Some(8));

        group.record_members(
            2,
            3,
            Some(4),
            &[
                (4, "127.0.0.1:7004"),
                (5, "0.0.0.0:7005"),
                (6, "127.0.0.1:7006"),
            ],
        );
        let route = group.route(2).expect("route recorded");
        assert_eq!(route.epoch(), 3);
        assert_eq!(route.leader(), Some(4));
        assert_eq!(route.members(), &[4, 5, 6]);
        assert!(route.own());
        assert_eq!(group.routes.address(4), Some("127.0.0.1:7004"));
        assert_eq!(group.routes.address(5), None, "unroutable address filtered");
        assert_eq!(group.routes.address(6), Some("127.0.0.1:7006"));

        // Lower-rank entry does not regress the stored route.
        let stale = Entry::new(
            2,
            0,
            1,
            Some(9),
            Some(6),
            vec![
                Member::new(
                    6,
                    0,
                    vec![Address::new(USE_CLIENT, "127.0.0.1:7006").unwrap()],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        group.update_route(&stale, false);
        assert_eq!(group.route(2).unwrap().epoch(), 3);
        assert_eq!(group.route(2).unwrap().leader(), Some(4));

        // Higher-count own entry supersedes cleanly.
        let raised = Entry::new(
            2,
            1,
            1,
            Some(1),
            Some(6),
            vec![
                Member::new(
                    6,
                    0,
                    vec![Address::new(USE_CLIENT, "127.0.0.1:7006").unwrap()],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        group.update_route(&raised, true);
        assert_eq!(group.route(2).unwrap().count(), 1);
        assert_eq!(group.route(2).unwrap().leader(), Some(6));

        // Out-of-range partition is ignored.
        group.record_members(99, 1, Some(1), &[(1, "127.0.0.1:7001")]);
        assert!(group.route(99).is_none());

        // Stale rejected `own = true` update must NOT overwrite `addr_to_node`
        // for an existing address held by a fresher route.
        let addr6: SocketAddr = "127.0.0.1:7006".parse().unwrap();
        assert_eq!(group.addr_to_node.get(&addr6), Some(&6));
        let stale_own = Entry::new(
            2,
            0,
            1,
            Some(1),
            Some(9),
            vec![
                Member::new(
                    9,
                    0,
                    vec![Address::new(USE_CLIENT, "127.0.0.1:7006").unwrap()],
                )
                .unwrap(),
            ],
        )
        .unwrap();
        group.update_route(&stale_own, true);
        assert_eq!(group.addr_to_node.get(&addr6), Some(&6));

        // Failure resolution recovers via `Routes` even if `addr_to_node` is cleared,
        // and barring a learned address permanently rejects it in `target_from_addr`.
        group.addr_to_node.clear();
        let learned_target = HopTarget::Learned {
            addr: addr6,
            node: None,
        };
        group.record_failure(learned_target, Some(2), true);
        assert!(group.route(2).is_some_and(|r| r.stale() && r.failed()));
        assert_eq!(group.target_from_addr(addr6, Some(6)), None);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn fleet_tls_node_suffix_parsing_is_strict() {
        assert_eq!(parse_fleet_node_suffix("n0.fleet.test"), Some("fleet.test"));
        assert_eq!(
            parse_fleet_node_suffix("n65534.prod.internal"),
            Some("prod.internal")
        );
        assert_eq!(parse_fleet_node_suffix("n01.fleet.test"), None);
        assert_eq!(parse_fleet_node_suffix("n65535.fleet.test"), None);
        assert_eq!(parse_fleet_node_suffix("localhost"), None);
        assert_eq!(parse_fleet_node_suffix("zero.node-0"), None);
        assert_eq!(parse_fleet_node_suffix("n0."), None);
        assert_eq!(parse_fleet_node_suffix("n0..fleet.test"), None);
        assert_eq!(parse_fleet_node_suffix("n0.fleet.test."), None);
    }

    #[test]
    fn group_client_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<GroupClient>();
    }

    #[test]
    fn set_affine_and_attach_backoff_validation_and_state() {
        let seed: SocketAddr = "127.0.0.1:7000".parse().unwrap();
        let mut group = GroupClient::new(vec![seed]);
        assert!(!group.is_affine());
        assert_eq!(group.attached_count(), 0);
        assert_eq!(group.misrouted(), 0);
        assert!(!group.is_attached(0));
        assert_eq!(group.attached_addr(0), None);

        assert_eq!(
            group
                .set_attach_backoff(Duration::ZERO, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            group
                .set_attach_backoff(Duration::from_secs(5), Duration::from_secs(2))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        group
            .set_attach_backoff(Duration::from_millis(50), Duration::from_millis(200))
            .unwrap();

        group.set_affine(true);
        assert!(group.is_affine());
        group.record_attach_backoff(seed, 0);
        assert_eq!(group.attach_backoff.len(), 1);
        assert_eq!(
            group.attach_backoff.get(&(seed, 0)).unwrap().backoff,
            Duration::from_millis(50)
        );
        group.record_attach_backoff(seed, 0);
        assert_eq!(
            group.attach_backoff.get(&(seed, 0)).unwrap().backoff,
            Duration::from_millis(100)
        );
        group.record_attach_backoff(seed, 0);
        assert_eq!(
            group.attach_backoff.get(&(seed, 0)).unwrap().backoff,
            Duration::from_millis(200)
        );
        group.record_attach_backoff(seed, 0);
        assert_eq!(
            group.attach_backoff.get(&(seed, 0)).unwrap().backoff,
            Duration::from_millis(200)
        );

        group.set_affine(false);
        assert!(!group.is_affine());
        assert!(group.attach_backoff.is_empty());
        assert_eq!(group.attached_count(), 0);

        // Duration::MAX backoff does not overflow into 0 ms backoff.
        group
            .set_attach_backoff(Duration::MAX, Duration::MAX)
            .unwrap();
        group.record_attach_backoff(seed, 0);
        let entry = group.attach_backoff.get(&(seed, 0)).unwrap();
        assert!(Instant::now().saturating_duration_since(entry.since) < entry.backoff);
    }

    #[test]
    fn key_rewrite_runs_before_placement_key_and_clears_exceptions() {
        let seed: SocketAddr = "127.0.0.1:7000".parse().unwrap();
        let mut group = GroupClient::new(vec![seed]);
        let rule = PartitionRule::prefix(b':', 1).unwrap();
        group.set_partition_rule(rule).unwrap();
        group.set_partitions(Some(8));

        let now = Instant::now();
        group.exceptions.confirm(b"tenant-a", 3, now);
        assert_eq!(group.cached_exception(b"tenant-a"), Some(3));

        // Installing key rewrite clears stale exceptions, then applies before
        // `placement_key` extraction.
        group.set_key_rewrite(|k| {
            let mut out = b"tenant-a:".to_vec();
            out.extend_from_slice(k);
            out
        });
        assert_eq!(group.exception_cache_len(), 0);

        group.exceptions.confirm(b"tenant-a", 5, now);
        assert_eq!(group.partition_of(b"acct-1"), Some(5));
        assert_eq!(group.route_partition_at(b"acct-1", now).unwrap(), Some(5));

        group.clear_key_rewrite();
        assert_eq!(group.exception_cache_len(), 0);
    }
}
