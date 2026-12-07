//! TLS 1.3 keying-material export, generation tracking, HKDF-SHA256 derivation,
//! and in-place AES-256-GCM sealing for RDMA peer links.
//!
//! Only TLS 1.3 connections contribute exporter secrets (RFC 8446 §7.5), using
//! the unregistered experimental label [`EXPORTER_LABEL`] (RFC 5705 §4) and an
//! empty context slice. Every session key derives via HKDF-SHA256 with the
//! session identifier and both 128-bit peer nonces in the salt, and the
//! fixed-width cluster, sender, receiver, traffic path, and epoch in the info
//! field.
//!
//! Fragment keys rotate every `2^22` SENDs ([`EPOCH_FRAGMENTS`]). With a
//! maximum fragment size of `2^15` bytes ([`FRAGMENT`]), one key protects at
//! most `2^37` bytes (`2^23` full-size `2^14`-byte TLS records), staying below
//! RFC 8446 §5.5's `2^24.5` full-size AES-GCM record bound.
//!
//! All exported secrets, intermediate HKDF PRKs, raw key buffers, and expanded
//! AES-256-GCM key schedules live inside [`Wiped`] so dropping them overwrites
//! their bytes with volatile zeros. No secret bytes are ever formatted by
//! `Debug` or `Display`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, PoisonError, RwLock, Weak};

use zr_base::wipe::Wiped;
use zr_io::rdma::buffers::FRAGMENT;
use zr_io::rdma::frame::{self, AAD_LEN, EPOCH_FRAGMENTS, Refused, Seal, TAG_LEN};
use zr_runtime::rdma::{Direction, KeyParams, RdmaKeys};
use zr_transport::ring::{aead, hkdf};
use zr_transport::rustls::{self, ProtocolVersion};

/// RFC 5705 §4 unregistered experimental label passed to TLS 1.3
/// `export_keying_material`.
pub const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-zero-rs-rdma-v1";

/// Empty context slice passed to TLS 1.3 `export_keying_material` so both ends
/// hash identical empty context bytes (RFC 8446 §7.5).
pub const EXPORTER_CONTEXT: &[u8] = &[];

/// Length in bytes exported from each completed TLS 1.3 peer connection.
pub const EXPORT_LEN: usize = 32;

/// Length in bytes of each derived AES-256-GCM fragment key.
pub const KEY_LEN: usize = 32;

/// Fixed domain-separation prefix placed at the start of HKDF-SHA256 `info`.
pub const HKDF_INFO_PREFIX: &[u8] = b"zero-rs rdma v1";

/// Fixed byte width of HKDF-SHA256 `salt`: `session_id (8) || nonce_a (16) || nonce_b (16)`.
const HKDF_SALT_LEN: usize = 8 + 16 + 16;

/// Fixed byte width of HKDF-SHA256 `info`:
/// `prefix (15) || cluster_id (8) || sender (2) || receiver (2) || class (1) || epoch (8)`.
const HKDF_INFO_LEN: usize = HKDF_INFO_PREFIX.len() + 8 + 2 + 2 + 1 + 8;

/// Maximum retired generation tracking entries kept per `(peer, direction)`
/// slot while previously derived [`Aes256GcmSeal`] instances remain open.
pub const MAX_RETIRED_PER_SLOT: usize = 16;

/// Hard upper bound on `(peer, direction)` slots held in one [`KeyTable`].
pub const MAX_TABLE_SLOTS: usize = 16_384;

const _: () = {
    assert!(FRAGMENT <= (1u32 << 15));
    assert!(EPOCH_FRAGMENTS == (1u64 << 22));
    assert!(AAD_LEN == 36);
    assert!(TAG_LEN == 16);
    assert!(HKDF_SALT_LEN == 40);
    assert!(HKDF_INFO_LEN == 36);
};

fn read_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_unpoisoned<T>(rw: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(PoisonError::into_inner)
}

/// 32-byte secret exported from one completed TLS 1.3 handshake.
///
/// Boxed inside [`Wiped`] so moving this wrapper moves only a pointer, and
/// dropping it overwrites every byte on the heap with volatile zeros.
pub struct ExportedSecret(Box<Wiped<[u8; EXPORT_LEN]>>);

impl ExportedSecret {
    /// Wraps raw exporter bytes inside a heap-allocated [`Wiped`] buffer.
    pub fn from_bytes(bytes: [u8; EXPORT_LEN]) -> Self {
        Self(Box::new(Wiped::new(bytes)))
    }

    /// Constant-time equality comparison against `other` without exposing raw
    /// key bytes.
    pub fn eq_bytes(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&a, &b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        core::hint::black_box(diff) == 0
    }
}

impl fmt::Debug for ExportedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExportedSecret([redacted])")
    }
}

/// Mutable wrapper passed to `rustls::Connection::export_keying_material` so
/// the exported bytes are written directly into their final heap [`Wiped`] slot
/// and wiped even if export fails.
struct ExportBuf(Box<Wiped<[u8; EXPORT_LEN]>>);

impl AsMut<[u8]> for ExportBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut **self.0
    }
}

/// Exports 32 bytes from `tls` when its handshake has completed and the
/// negotiated protocol version is strictly TLS 1.3.
///
/// Returns `None` if the handshake is still running, the negotiated version is
/// not [`ProtocolVersion::TLSv1_3`], or the TLS provider declines export.
pub fn export_tls13_secret(tls: &rustls::Connection) -> Option<ExportedSecret> {
    if tls.is_handshaking() || tls.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return None;
    }
    let buf = ExportBuf(Box::new(Wiped::new([0u8; EXPORT_LEN])));
    let filled = tls
        .export_keying_material(buf, EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
        .ok()?;
    Some(ExportedSecret(filled.0))
}

struct Aes256GcmKeyLen;

impl hkdf::KeyType for Aes256GcmKeyLen {
    #[inline]
    fn len(&self) -> usize {
        KEY_LEN
    }
}

#[inline]
const fn params_valid(params: &KeyParams) -> bool {
    if params.sender == params.receiver {
        return false;
    }
    match params.direction {
        Direction::Out => params.receiver == params.peer,
        Direction::In => params.sender == params.peer,
    }
}

fn derive_key(
    secret: &[u8; EXPORT_LEN],
    params: &KeyParams,
) -> Option<Box<Wiped<aead::LessSafeKey>>> {
    let mut salt = [0u8; HKDF_SALT_LEN];
    salt[0..8].copy_from_slice(&params.session_id.to_le_bytes());
    salt[8..24].copy_from_slice(&params.nonce_a);
    salt[24..40].copy_from_slice(&params.nonce_b);

    let mut info = [0u8; HKDF_INFO_LEN];
    let p = HKDF_INFO_PREFIX.len();
    info[0..p].copy_from_slice(HKDF_INFO_PREFIX);
    info[p..p + 8].copy_from_slice(&params.cluster_id.to_le_bytes());
    info[p + 8..p + 10].copy_from_slice(&params.sender.to_le_bytes());
    info[p + 10..p + 12].copy_from_slice(&params.receiver.to_le_bytes());
    info[p + 12] = params.lane.as_u8();
    info[p + 13..p + 21].copy_from_slice(&params.epoch.to_le_bytes());

    let hkdf_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt);
    let prk = Wiped::new(hkdf_salt.extract(secret.as_slice()));
    let info_parts = [info.as_slice()];
    let okm = prk.expand(&info_parts, Aes256GcmKeyLen).ok()?;
    let mut raw = Wiped::new([0u8; KEY_LEN]);
    okm.fill(&mut *raw).ok()?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, raw.as_slice()).ok()?;
    Some(Box::new(Wiped::new(aead::LessSafeKey::new(unbound))))
}

/// Derives a standalone [`Aes256GcmSeal`] from `secret` and `params`.
///
/// Returns `None` if `params` names identical sender/receiver or mismatches its
/// direction against `params.peer`.
pub fn derive_seal(secret: &ExportedSecret, params: KeyParams) -> Option<Aes256GcmSeal> {
    if !params_valid(&params) {
        return None;
    }
    let key = derive_key(&secret.0, &params)?;
    Some(Aes256GcmSeal { key, _guard: None })
}

/// Shared per-generation reference count and retirement flag.
///
/// Paired with a `SeqCst` Dekker fence between `SealGuard::drop` and
/// `PeerDirSlot::retire_current` so dropping an active generation's seal during
/// epoch rollover skips acquiring the table write lock.
struct GenRefState {
    active_seals: AtomicUsize,
    retired: AtomicBool,
}

impl GenRefState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active_seals: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
        })
    }
}

/// Drop guard decrementing the active seal reference count for a generation and
/// pruning its retired table entry once the last seal using it ends.
struct SealGuard {
    inner: Weak<KeyTableInner>,
    peer: u16,
    direction: Direction,
    generation: u64,
    state: Arc<GenRefState>,
}

impl Drop for SealGuard {
    fn drop(&mut self) {
        if self.state.active_seals.fetch_sub(1, Ordering::AcqRel) == 1 {
            fence(Ordering::SeqCst);
            if self.state.retired.load(Ordering::Acquire)
                && let Some(inner) = self.inner.upgrade()
            {
                inner.prune_retired(self.peer, self.direction, self.generation);
            }
        }
    }
}

/// In-place AES-256-GCM implementation of [`Seal`] backed by `ring`.
///
/// The expanded key schedule lives in a heap-boxed [`Wiped`] wrapper and is
/// overwritten with volatile zeros on drop.
pub struct Aes256GcmSeal {
    key: Box<Wiped<aead::LessSafeKey>>,
    _guard: Option<SealGuard>,
}

impl fmt::Debug for Aes256GcmSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256GcmSeal")
            .field("algorithm", &"AES-256-GCM")
            .finish_non_exhaustive()
    }
}

impl Seal for Aes256GcmSeal {
    fn seal(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) {
        let nonce = aead::Nonce::assume_unique_for_key(frame::nonce(number));
        match self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad.as_slice()), payload)
        {
            Ok(computed) if computed.as_ref().len() == TAG_LEN => {
                tag.copy_from_slice(computed.as_ref());
            }
            _ => {
                // Never leave plaintext exposed if an out-of-range slice is ever supplied.
                payload.fill(0);
                tag.fill(0);
            }
        }
    }

    fn open(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refused> {
        let nonce = aead::Nonce::assume_unique_for_key(frame::nonce(number));
        match self.key.open_in_place_separate_tag(
            nonce,
            aead::Aad::from(aad.as_slice()),
            aead::Tag::from(*tag),
            payload,
            0..,
        ) {
            Ok(_) => Ok(()),
            Err(_) => {
                payload.fill(0);
                Err(Refused)
            }
        }
    }
}

struct CurrentEntry {
    generation: u64,
    secret: ExportedSecret,
    state: Arc<GenRefState>,
}

struct RetiredEntry {
    generation: u64,
    state: Arc<GenRefState>,
}

#[derive(Default)]
struct PeerDirSlot {
    current: Option<CurrentEntry>,
    retired: VecDeque<RetiredEntry>,
}

impl PeerDirSlot {
    fn prune_zero_retired(&mut self) {
        self.retired
            .retain(|r| r.state.active_seals.load(Ordering::Acquire) > 0);
    }

    fn retire_current(&mut self) {
        let Some(old) = self.current.take() else {
            return;
        };
        // Immediately wipe the raw TLS 1.3 exporter secret as soon as the
        // connection closes or is superseded so no fresh epoch key can be
        // derived from a closed or revoked link.
        drop(old.secret);
        old.state.retired.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        if old.state.active_seals.load(Ordering::Acquire) > 0 {
            self.prune_zero_retired();
            while self.retired.len() >= MAX_RETIRED_PER_SLOT {
                self.retired.pop_front();
            }
            self.retired.push_back(RetiredEntry {
                generation: old.generation,
                state: old.state,
            });
        }
    }

    fn is_empty(&self) -> bool {
        self.current.is_none() && self.retired.is_empty()
    }
}

struct KeyTableInner {
    next_gen: AtomicU64,
    max_slots: usize,
    slots: RwLock<HashMap<(u16, Direction), PeerDirSlot>>,
}

impl KeyTableInner {
    fn allocate_generation(&self) -> Option<u64> {
        self.next_gen
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                cur.checked_add(1)
            })
            .ok()
    }

    fn clear_current(&self, peer: u16, direction: Direction) {
        let mut slots = write_unpoisoned(&self.slots);
        if let Some(slot) = slots.get_mut(&(peer, direction)) {
            slot.retire_current();
            if slot.is_empty() {
                slots.remove(&(peer, direction));
            }
        }
    }

    fn remove_if_generation(&self, peer: u16, direction: Direction, generation: u64) {
        let mut slots = write_unpoisoned(&self.slots);
        if let Some(slot) = slots.get_mut(&(peer, direction)) {
            if slot
                .current
                .as_ref()
                .is_some_and(|entry| entry.generation == generation)
            {
                slot.retire_current();
            }
            slot.prune_zero_retired();
            if slot.is_empty() {
                slots.remove(&(peer, direction));
            }
        }
    }

    fn prune_retired(&self, peer: u16, direction: Direction, generation: u64) {
        let mut slots = write_unpoisoned(&self.slots);
        if let Some(slot) = slots.get_mut(&(peer, direction)) {
            slot.retired.retain(|r| {
                !(r.generation == generation && r.state.active_seals.load(Ordering::Acquire) == 0)
            });
            if slot.is_empty() {
                slots.remove(&(peer, direction));
            }
        }
    }
}

fn ensure_slot_room(slots: &mut HashMap<(u16, Direction), PeerDirSlot>, max_slots: usize) -> bool {
    if slots.len() < max_slots {
        return true;
    }
    slots.retain(|_, slot| {
        slot.prune_zero_retired();
        !slot.is_empty()
    });
    if slots.len() < max_slots {
        return true;
    }
    let oldest_retired = slots
        .iter()
        .filter(|(_, slot)| slot.current.is_none())
        .filter_map(|(&key, slot)| slot.retired.front().map(|r| (r.generation, key)))
        .min_by_key(|&(gen_num, _)| gen_num)
        .map(|(_, key)| key);
    if let Some(evict) = oldest_retired {
        slots.remove(&evict);
        return true;
    }
    false
}

/// Bounded per-peer, per-direction table of live TLS 1.3 exporter secrets and
/// monotonic connection generations implementing [`RdmaKeys`].
///
/// Dropping an older connection's [`KeyLease`] never removes a newer
/// generation installed for the same `(peer, direction)`. Retired generation
/// tracking records stay present until every [`Aes256GcmSeal`] derived from
/// that generation is dropped (up to [`MAX_RETIRED_PER_SLOT`] per slot), while
/// the raw exporter secret itself is wiped immediately upon replacement or
/// closure.
#[derive(Clone)]
pub struct KeyTable {
    inner: Arc<KeyTableInner>,
}

impl KeyTable {
    /// Creates a table sized for up to `max_peers` peers (both directions plus
    /// draining headroom), capped at [`MAX_TABLE_SLOTS`].
    pub fn new(max_peers: usize) -> Arc<Self> {
        let slots = max_peers.max(1).saturating_mul(4).min(MAX_TABLE_SLOTS);
        Self::with_max_slots(slots)
    }

    /// Creates a table holding at most `max_slots` `(peer, direction)` entries
    /// (clamped to `1..=MAX_TABLE_SLOTS`).
    pub fn with_max_slots(max_slots: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(KeyTableInner {
                next_gen: AtomicU64::new(1),
                max_slots: max_slots.clamp(1, MAX_TABLE_SLOTS),
                slots: RwLock::new(HashMap::new()),
            }),
        })
    }

    /// Installs `secret` as the new current generation for `(peer, direction)`,
    /// returning a [`KeyLease`] that removes only this generation on drop.
    ///
    /// Returns `None` (and immediately wipes `secret`) if the monotonic
    /// generation counter is exhausted or the table is full of live peer
    /// connections.
    pub fn install(
        &self,
        peer: u16,
        direction: Direction,
        secret: ExportedSecret,
    ) -> Option<KeyLease> {
        let Some(generation) = self.inner.allocate_generation() else {
            drop(secret);
            self.inner.clear_current(peer, direction);
            return None;
        };
        let mut slots = write_unpoisoned(&self.inner.slots);
        let key = (peer, direction);
        if !slots.contains_key(&key) && !ensure_slot_room(&mut slots, self.inner.max_slots) {
            drop(secret);
            return None;
        }
        let slot = slots.entry(key).or_default();
        slot.retire_current();
        slot.current = Some(CurrentEntry {
            generation,
            secret,
            state: GenRefState::new(),
        });
        Some(KeyLease {
            inner: Arc::downgrade(&self.inner),
            peer,
            direction,
            generation,
        })
    }

    /// Exports 32 bytes from `tls` (strictly TLS 1.3) and installs them for
    /// `(peer, direction)`.
    ///
    /// If `tls` is not a completed TLS 1.3 connection (or export fails), any
    /// older current entry for `(peer, direction)` is immediately cleared and
    /// `None` is returned so the peer stays on TLS.
    pub fn install_from_tls(
        &self,
        tls: &rustls::Connection,
        peer: u16,
        direction: Direction,
    ) -> Option<KeyLease> {
        match export_tls13_secret(tls) {
            Some(secret) => self.install(peer, direction, secret),
            None => {
                self.inner.clear_current(peer, direction);
                None
            }
        }
    }

    /// Clears the current entry for `(peer, direction)` without removing any
    /// retired entries whose seals are still alive.
    pub fn clear_current(&self, peer: u16, direction: Direction) {
        self.inner.clear_current(peer, direction);
    }

    /// Returns whether `generation` is either current or still tracked as
    /// retired with at least one live seal for `(peer, direction)`.
    pub fn has_generation(&self, peer: u16, direction: Direction, generation: u64) -> bool {
        let slots = read_unpoisoned(&self.inner.slots);
        let Some(slot) = slots.get(&(peer, direction)) else {
            return false;
        };
        if slot
            .current
            .as_ref()
            .is_some_and(|e| e.generation == generation)
        {
            return true;
        }
        slot.retired
            .iter()
            .any(|r| r.generation == generation && r.state.active_seals.load(Ordering::Acquire) > 0)
    }

    /// Number of live `(peer, direction)` slots currently stored in the table.
    pub fn slot_count(&self) -> usize {
        read_unpoisoned(&self.inner.slots).len()
    }

    /// Number of retired generation records currently tracked for
    /// `(peer, direction)`.
    pub fn retired_count(&self, peer: u16, direction: Direction) -> usize {
        read_unpoisoned(&self.inner.slots)
            .get(&(peer, direction))
            .map_or(0, |slot| slot.retired.len())
    }

    /// Count of live [`Aes256GcmSeal`] instances derived from `generation` for
    /// `(peer, direction)`.
    pub fn active_seal_count(&self, peer: u16, direction: Direction, generation: u64) -> usize {
        let slots = read_unpoisoned(&self.inner.slots);
        let Some(slot) = slots.get(&(peer, direction)) else {
            return 0;
        };
        if let Some(cur) = &slot.current
            && cur.generation == generation
        {
            return cur.state.active_seals.load(Ordering::Acquire);
        }
        slot.retired
            .iter()
            .find(|r| r.generation == generation)
            .map_or(0, |r| r.state.active_seals.load(Ordering::Acquire))
    }
}

impl fmt::Debug for KeyTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slots = read_unpoisoned(&self.inner.slots);
        f.debug_struct("KeyTable")
            .field("slots", &slots.len())
            .field("max_slots", &self.inner.max_slots)
            .finish_non_exhaustive()
    }
}

impl RdmaKeys for KeyTable {
    fn generation(&self, peer: u16, dir: Direction) -> Option<u64> {
        read_unpoisoned(&self.inner.slots)
            .get(&(peer, dir))
            .and_then(|slot| slot.current.as_ref())
            .map(|entry| entry.generation)
    }

    fn seal_for(&self, params: KeyParams, generation: u64) -> Option<Box<dyn Seal + Send>> {
        if generation == 0 || !params_valid(&params) {
            return None;
        }
        let slots = read_unpoisoned(&self.inner.slots);
        let entry = slots
            .get(&(params.peer, params.direction))?
            .current
            .as_ref()?;
        if entry.generation != generation {
            return None;
        }
        let key = derive_key(&entry.secret.0, &params)?;
        entry.state.active_seals.fetch_add(1, Ordering::AcqRel);
        let guard = SealGuard {
            inner: Arc::downgrade(&self.inner),
            peer: params.peer,
            direction: params.direction,
            generation,
            state: Arc::clone(&entry.state),
        };
        Some(Box::new(Aes256GcmSeal {
            key,
            _guard: Some(guard),
        }))
    }
}

/// Ownership handle for one TLS connection's entry in a [`KeyTable`].
///
/// Dropping the lease clears `(peer, direction)` only if the slot's current
/// generation still equals [`KeyLease::generation`].
pub struct KeyLease {
    inner: Weak<KeyTableInner>,
    peer: u16,
    direction: Direction,
    generation: u64,
}

impl KeyLease {
    /// Monotonic generation identifier assigned to this TLS connection.
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for KeyLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLease")
            .field("peer", &self.peer)
            .field("direction", &self.direction)
            .field("generation", &self.generation)
            .finish()
    }
}

impl Drop for KeyLease {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            inner.remove_if_generation(self.peer, self.direction, self.generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use zr_io::rdma::frame::Lane;

    use super::*;

    fn sample_params(direction: Direction, sender: u16, receiver: u16, peer: u16) -> KeyParams {
        KeyParams {
            cluster_id: 0x1122_3344_5566_7788,
            sender,
            receiver,
            peer,
            direction,
            lane: Lane::Protocol,
            session_id: 0xAABB_CCDD_EEFF_0011,
            nonce_a: [0x12; 16],
            nonce_b: [0x34; 16],
            epoch: 0,
        }
    }

    #[test]
    fn debug_formats_redact_secret_bytes() {
        let secret = ExportedSecret::from_bytes([0xAB; EXPORT_LEN]);
        let secret_dbg = format!("{secret:?}");
        assert!(
            !secret_dbg.contains("171") && !secret_dbg.contains("ab") && !secret_dbg.contains("AB")
        );
        assert!(secret_dbg.contains("redacted"));

        let params = sample_params(Direction::Out, 0, 1, 1);
        let seal = derive_seal(&secret, params).unwrap();
        let seal_dbg = format!("{seal:?}");
        assert!(seal_dbg.contains("AES-256-GCM"));
        assert!(!seal_dbg.contains("171"));

        let table = KeyTable::new(4);
        let lease = table.install(1, Direction::Out, secret).unwrap();
        let lease_dbg = format!("{lease:?}");
        let table_dbg = format!("{table:?}");
        assert!(lease_dbg.contains("KeyLease") && table_dbg.contains("KeyTable"));
    }

    #[test]
    fn params_reject_self_or_mismatched_peer_direction() {
        let secret = ExportedSecret::from_bytes([0x55; EXPORT_LEN]);
        assert!(derive_seal(&secret, sample_params(Direction::Out, 1, 1, 1)).is_none());
        assert!(derive_seal(&secret, sample_params(Direction::Out, 0, 1, 2)).is_none());
        assert!(derive_seal(&secret, sample_params(Direction::In, 0, 1, 1)).is_none());
        assert!(derive_seal(&secret, sample_params(Direction::Out, 0, 1, 1)).is_some());
        assert!(derive_seal(&secret, sample_params(Direction::In, 0, 1, 0)).is_some());
    }
}
