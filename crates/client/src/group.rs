//! A client of a replication group.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;
use std::net::{SocketAddr, TcpStream};
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use zr_core::placement::MAX_HOPS;
use zr_core::{
    IdemKey, PartitionId, PartitionRule, Partitioner, PlacementKeyError, Refusal, RefusalCode,
};
use zr_gateway::{Kind, Message, Reply};
use zr_wire::ClientConfig;

use crate::Client;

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

/// Maximum number of plain-TCP connections cached for redirect addresses not
/// listed in the initial `nodes` slice.
const MAX_LEARNED: usize = 64;

/// Maximum number of learned `partition -> target` hints kept for `Moved`
/// redirection.
const MAX_PARTITION_HINTS: usize = 4096;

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
    Node(usize),
    Addr(SocketAddr),
}

fn is_routable_redirect(addr: SocketAddr) -> bool {
    !addr.ip().is_unspecified() && !addr.ip().is_multicast() && addr.port() != 0
}

/// What a group's connections are made with when they go over TLS.
#[cfg(feature = "tls")]
struct Tls {
    /// The roots and the protocol, shared by every connection.
    settings: Arc<rustls::ClientConfig>,
    /// The name each node's certificate is checked against.
    names: Vec<rustls::pki_types::ServerName<'static>>,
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
    /// Plain-TCP connections learned from `NotLeader` field 1 addresses that
    /// are not in `nodes`. Never populated on TLS clients because learned
    /// addresses carry no verified server name.
    learned: HashMap<SocketAddr, Client>,
    /// The node index a request goes to first when `learned_at` is `None`.
    at: usize,
    /// When set, the learned plain-TCP redirect address a request goes to
    /// first.
    learned_at: Option<SocketAddr>,
    /// Set by [`GroupClient::set_node`] so the very next call starts at the
    /// explicitly chosen node before consulting the exception cache.
    pin_next: bool,
    /// Best known target for each partition seen in replies or `NotLeader`
    /// field 2, used when following `Moved`.
    partition_targets: HashMap<PartitionId, HopTarget>,
    /// Bounded LRU + TTL cache of `placement_key -> PartitionId` exceptions
    /// learned from [`RefusalCode::Moved`].
    exceptions: ExceptionCache,
    /// Partition rule used to extract placement keys for `exceptions`.
    partition_rule: PartitionRule,
    /// Whether `partition_rule` was set explicitly by the caller.
    rule_explicit: bool,
    /// Known partition count used to reject out-of-range `Moved` partitions.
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
}

impl GroupClient {
    /// A client of the group whose nodes listen at `nodes`, in the order of
    /// their replica numbers. It connects to a node when it first needs it.
    pub fn new(nodes: Vec<SocketAddr>) -> GroupClient {
        GroupClient::with_config(nodes, ClientConfig::default())
    }

    /// A client of the group whose nodes listen at `nodes`, whose
    /// connections are held to `config`.
    pub fn with_config(nodes: Vec<SocketAddr>, config: ClientConfig) -> GroupClient {
        // Keys of different clients must differ: the high half is drawn at
        // random, as the standard library seeds its hash maps.
        let key_base = RandomState::new().hash_one(SystemTime::now());
        GroupClient {
            clients: nodes.iter().map(|_| None).collect(),
            learned: HashMap::new(),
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
    /// names goes over TLS like any other.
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
        let settings = crate::tls::settings(roots, zr_wire::ALPN)?;
        let addrs = nodes.iter().map(|(addr, _)| *addr).collect();
        let mut group = GroupClient::with_config(addrs, config);
        group.tls = Some(Tls { settings, names });
        Ok(group)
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
        for client in self.learned.values_mut() {
            client.set_read_timeout(timeout)?;
        }
        Ok(())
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
    /// count used to validate partition identifiers carried in `Moved`
    /// refusals. Any cached entry at or above the new count is removed.
    pub fn set_partitions(&mut self, partitions: Option<u32>) {
        let count = partitions.filter(|&n| n > 0);
        self.known_partitions = count;
        self.partitions_explicit = count.is_some();
        if let Some(n) = count {
            self.exceptions.retain_below(n);
            if let Some(partitioner) = self.partitioner {
                self.partitioner = Partitioner::with_routing_hash(n, partitioner.routing_hash())
                    .with_rule(self.partition_rule)
                    .ok();
            }
        } else {
            self.partitioner = None;
        }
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
        let pk = self.partition_rule.placement_key(key)?;
        if let Some(partition) = self.exceptions.get(pk, now) {
            return Ok(Some(partition));
        }
        Ok(self.partitioner.map(|p| p.partition_of(key)))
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
        if node >= self.nodes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the group has no node {node}"),
            ));
        }
        if self.clients[node].is_none() {
            let mut client = self.connect(node)?;
            client.set_read_timeout(self.read_timeout)?;
            self.observe_hello(&client);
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
    /// refusals steer the next request and, when [`Message::safe_to_repeat`]
    /// holds, resend this one under one shared hop bound ([`Self::max_hops`],
    /// defaulting to [`MAX_HOPS`]).
    ///
    /// Safe to send again is what [`Message::safe_to_repeat`] says: a query,
    /// a subscribe or an unsubscribe, and a command with an idempotency key,
    /// which [`command`](GroupClient::command) always gives one. For
    /// `NotLeader`, field 1 (`address`) in the TLV block is preferred over the
    /// replica-number hint (over TLS, only addresses present in the configured
    /// `nodes` list are dialed). For `Moved`, a previously learned target for
    /// the named partition is preferred, falling back to rotating through the
    /// configured nodes. Once `max_hops` redirects have been followed, the
    /// last refusal is returned. Any other message (a command made with
    /// [`Message::command`] and no key, or a signal) is never sent again: the
    /// refusal is returned as it came, and the command or signal may or may
    /// not have taken effect.
    ///
    /// A connection that fails is closed, and the next request goes to the
    /// next node first. An `Err` means the request may or may not have
    /// reached its node, as with [`Client::call`].
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        self.call_at(message, Instant::now())
    }

    /// Same as [`GroupClient::call`], evaluating and stamping routing
    /// exception cache entries against monotonic instant `now`.
    pub fn call_at(&mut self, message: Message, now: Instant) -> io::Result<Reply> {
        let pinned = std::mem::take(&mut self.pin_next);
        let routing_key = is_key_bearing(message.kind).then(|| message.key.clone());
        let mut current = if !pinned
            && let Some(key) = routing_key.as_deref()
            && let Ok(pk) = self.partition_rule.placement_key(key)
            && let Some(partition) = self.exceptions.get(pk, now)
            && let Some(&target) = self.partition_targets.get(&partition)
        {
            target
        } else {
            self.current_target()
        };
        // Only what is safe to send again is kept to be sent again.
        let template = message.safe_to_repeat().then(|| message.clone());
        let mut outgoing = message;
        let mut used_hops = 0u32;
        loop {
            let reply = self.call_target(current, outgoing)?;
            if let Some(pos) = reply.position()
                && self.partition_valid(pos.partition)
            {
                self.remember_partition(pos.partition, current);
                if let Some(key) = routing_key.as_deref()
                    && let Ok(pk) = self.partition_rule.placement_key(key)
                {
                    self.exceptions.refresh_if_present(pk, pos.partition, now);
                }
            }
            let Reply::Refused(refusal) = &reply else {
                return Ok(reply);
            };
            if refusal.code == RefusalCode::Moved
                && let Some(key) = routing_key.as_deref()
                && let Ok(pk) = self.partition_rule.placement_key(key)
            {
                match refusal.partition {
                    Some(partition) if self.partition_valid(partition) => {
                        self.exceptions.confirm(pk, partition, now);
                    }
                    _ => {
                        self.exceptions.remove(pk);
                    }
                }
            }
            let Some(next) = self.next_target(current, refusal) else {
                return Ok(reply);
            };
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
            outgoing = again.clone();
        }
    }

    #[inline]
    fn partition_valid(&self, partition: PartitionId) -> bool {
        self.known_partitions.is_none_or(|count| partition < count)
    }

    fn observe_hello(&mut self, client: &Client) {
        let Some(hello) = client.server_hello() else {
            return;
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
    }

    fn current_target(&self) -> HopTarget {
        match self.learned_at {
            Some(addr) => HopTarget::Addr(addr),
            None => HopTarget::Node(self.at),
        }
    }

    fn set_target(&mut self, target: HopTarget) {
        match target {
            HopTarget::Node(node) => {
                self.at = node;
                self.learned_at = None;
            }
            HopTarget::Addr(addr) => {
                self.learned_at = Some(addr);
            }
        }
    }

    fn allows_learned_addr(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.is_none()
        }
        #[cfg(not(feature = "tls"))]
        {
            true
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

    fn next_target(&mut self, current: HopTarget, refusal: &Refusal) -> Option<HopTarget> {
        match refusal.code {
            RefusalCode::NotLeader => {
                let by_addr = refusal
                    .route
                    .as_deref()
                    .and_then(|rt| rt.address.as_deref())
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .filter(|&addr| is_routable_redirect(addr))
                    .and_then(|addr| {
                        if let Some(i) = self.nodes.iter().position(|&a| a == addr) {
                            Some(HopTarget::Node(i))
                        } else if self.allows_learned_addr() {
                            Some(HopTarget::Addr(addr))
                        } else {
                            None
                        }
                    });
                let target = by_addr.or_else(|| {
                    refusal
                        .leader
                        .map(usize::from)
                        .filter(|&i| i < self.nodes.len())
                        .map(HopTarget::Node)
                });
                if let Some(p) = refusal.partition {
                    if let Some(t) = target {
                        self.remember_partition(p, t);
                    } else if self.partition_targets.get(&p) == Some(&current) {
                        self.partition_targets.remove(&p);
                    }
                }
                target.filter(|&t| t != current)
            }
            RefusalCode::Moved => {
                if let Some(p) = refusal.partition
                    && self.partition_valid(p)
                    && let Some(&hint) = self.partition_targets.get(&p)
                {
                    if hint != current {
                        return Some(hint);
                    }
                    self.partition_targets.remove(&p);
                }
                if self.nodes.is_empty() {
                    return None;
                }
                match current {
                    HopTarget::Node(idx) if self.nodes.len() > 1 => {
                        Some(HopTarget::Node((idx + 1) % self.nodes.len()))
                    }
                    HopTarget::Node(_) => None,
                    HopTarget::Addr(_) => Some(HopTarget::Node(self.at % self.nodes.len())),
                }
            }
            _ => None,
        }
    }

    fn client_at_addr(&mut self, addr: SocketAddr) -> io::Result<&mut Client> {
        if !self.learned.contains_key(&addr) {
            let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
            let mut client = Client::plain(stream, self.config.clone(), self.connect_timeout)?;
            client.set_read_timeout(self.read_timeout)?;
            self.observe_hello(&client);
            if self.learned.len() >= MAX_LEARNED
                && let Some(&evict) = self.learned.keys().next()
            {
                self.learned.remove(&evict);
            }
            self.learned.insert(addr, client);
        }
        self.learned
            .get_mut(&addr)
            .ok_or_else(|| io::Error::other("the connection was just made"))
    }

    fn call_target(&mut self, target: HopTarget, message: Message) -> io::Result<Reply> {
        match target {
            HopTarget::Node(node) => {
                let result = self.client(node).and_then(|client| client.call(message));
                if result.is_err() {
                    // Whatever went wrong, the connection is not used again,
                    // any learned partition hints pointing here are pruned,
                    // and the next request tries the next node first.
                    self.clients[node] = None;
                    self.partition_targets.retain(|_, v| *v != target);
                    if self.at == node {
                        self.at = (node + 1) % self.nodes.len().max(1);
                    }
                }
                result
            }
            HopTarget::Addr(addr) => {
                let result = self
                    .client_at_addr(addr)
                    .and_then(|client| client.call(message));
                if result.is_err() {
                    self.learned.remove(&addr);
                    self.partition_targets.retain(|_, v| *v != target);
                    if self.learned_at == Some(addr) {
                        self.learned_at = None;
                    }
                }
                result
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
}
