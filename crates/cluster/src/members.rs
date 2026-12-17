//! Group member lists and quorum calculations.
//!
//! Each partition's replication group runs over an ordered list of up to
//! [`MAX_REPLICAS`] members. A node is identified by its operator-assigned
//! `u16` node number (0 to 65,534; [`NO_NODE`] is reserved for "no node"). A
//! replica's membership in a partition is identified by `(node, stint)`, where
//! formation members carry stint `0` and later joins draw a non-zero `u64`
//! stint. Inside the replica state machine every per-member table is indexed by
//! position in the ordered list, never by node number.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_core::record::{
    GROUP_BODY_MAX, INCARNATION_RECORD_LEN, IncarnationBody, RecordView, put_group_record,
    put_incarnation_record,
};
use zr_core::{Lsn, Nanos, Timestamp};
use zr_wal::GROUP_AREA_MAX;
pub use zr_wal::batch::{
    BATCH_FLAG_GROUP, BATCH_FLAG_INCARNATION, BATCH_FLAG_INCARNATION_RESERVED, BatchMark,
    batch_header_hash_for, check_replica_batch, check_replica_batch_mark,
    decode_replica_batch_header, decode_replica_batch_header_mark, encode_incarnation_batch,
};
use zr_wal::batch::{BATCH_HEADER, BatchHeader, batch_header_hash};

use crate::config::MAX_REPLICAS;
use crate::replica::LAST_VIEW;

/// Reserved node number meaning "no node".
pub const NO_NODE: u16 = u16::MAX;

/// Maximum encoded length of one `"host:port"` address in bytes.
pub const MAX_ADDRESS_LEN: usize = 128;

/// Maximum addresses carried for one member in an entry body or epoch notice.
pub const MAX_BODY_ADDRESSES: usize = 3;

/// Maximum addresses carried for one member in a superblock group area.
pub const MAX_AREA_ADDRESSES: usize = 4;

/// Maximum wire size in bytes of an encoded [`GroupRecord`] (epoch notice
/// payload): 29 fixed bytes plus up to 15 members of up to 401 bytes each.
pub const GROUP_RECORD_WIRE_MAX: usize =
    29 + (MAX_REPLICAS as usize) * (2 + 8 + 1 + 3 * (2 + MAX_ADDRESS_LEN));

/// Maximum size in bytes of an encoded [`EntryBody`]: 21 fixed bytes plus up
/// to 15 members of up to 401 bytes each (3 addresses of up to 128 bytes).
pub const ENTRY_BODY_MAX: usize = GROUP_BODY_MAX;

/// Format version byte written at offset 0 of a superblock [`GroupArea`].
pub const GROUP_AREA_VERSION: u8 = 1;

/// Fixed header length in bytes of an encoded [`GroupArea`] (including the
/// 1-byte member count).
pub const GROUP_AREA_HEADER_BYTES: usize = 61;

/// Maximum encoded size in bytes of a [`GroupArea`]: 61 fixed bytes plus up to
/// 15 members of up to 531 bytes each (4 addresses of up to 128 bytes).
pub const GROUP_AREA_ENCODED_MAX: usize =
    GROUP_AREA_HEADER_BYTES + (MAX_REPLICAS as usize) * (2 + 8 + 1 + 4 * (2 + MAX_ADDRESS_LEN));

/// [`GroupArea`] flag bit 0: the recovery healing mark `(view, position)` is set.
pub const AREA_FLAG_MARK: u8 = 1 << 0;

/// [`GroupArea`] flag bit 1: this replica started with no whole superblock copy
/// and is healing until its anchoring superblock write records a mark.
pub const AREA_FLAG_HEALING: u8 = 1 << 1;

/// Default head-hold duration for a membership change registration (2 seconds).
pub const DEFAULT_CHANGE_HOLD: Nanos = 2_000_000_000;

/// Maximum head-hold duration allowed for a membership change registration
/// (60 seconds).
pub const MAX_CHANGE_HOLD: Nanos = 60_000_000_000;

/// Draws a non-zero random membership stint from `rng`.
pub fn draw_stint(rng: &mut Rng) -> u64 {
    loop {
        let s = rng.next_u64();
        if s != 0 {
            return s;
        }
    }
}

const _: () = assert!(ENTRY_BODY_MAX == 6_036);
const _: () = assert!(GROUP_AREA_ENCODED_MAX == 8_026);
const _: () = assert!(GROUP_AREA_ENCODED_MAX <= GROUP_AREA_MAX);

/// Role a node holds for a single partition in its durable superblock group
/// area.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MemberRole {
    /// Full voting member listed by `(node, stint)` in the epoch record.
    #[default]
    Member = 0,
    /// Non-voting replica catching up before entering a group.
    Learner = 1,
    /// Removed replica kept only to answer lower-epoch peers with its notice.
    Retired = 2,
}

impl MemberRole {
    /// Parses the on-disk role byte (`0` member, `1` learner, `2` retired).
    pub const fn from_byte(byte: u8) -> Option<MemberRole> {
        match byte {
            0 => Some(MemberRole::Member),
            1 => Some(MemberRole::Learner),
            2 => Some(MemberRole::Retired),
            _ => None,
        }
    }

    /// Returns the on-disk role byte.
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

/// Durable record of a single membership epoch, carried in the superblock
/// group area and in [`crate::Body::Epoch`] notices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    /// Count of membership changes that produced this list (`0` at formation).
    pub epoch: u32,
    /// Log position of the marked entry batch that created this epoch (`0` for
    /// epoch `0`).
    pub q: u64,
    /// Chain hash of the log at `q` (`0` for epoch `0`).
    pub hash: u64,
    /// Lowest view number allowed in this epoch.
    pub first_view: u64,
    /// Ordered list of voting members in force for this epoch.
    pub members: Members,
}

impl GroupRecord {
    /// Builds the epoch-0 formation record for `members`.
    pub fn formation(members: Members) -> Self {
        Self {
            epoch: 0,
            q: 0,
            hash: 0,
            first_view: 0,
            members,
        }
    }

    /// Validates this record's invariants under `max_addrs` addresses per
    /// member (`MAX_BODY_ADDRESSES` for notices, `MAX_AREA_ADDRESSES` for
    /// superblock group areas).
    pub fn check(&self, max_addrs: usize) -> Result<(), &'static str> {
        if self.epoch == 0 && (self.q != 0 || self.hash != 0 || self.first_view != 0) {
            return Err("epoch 0 record has a non-zero entry position, hash, or first view");
        }
        if self.epoch > 0 && self.q == 0 {
            return Err("non-zero epoch record has entry position 0");
        }
        if self.first_view > LAST_VIEW {
            return Err("epoch record first view exceeds the last view");
        }
        for m in self.members.iter() {
            m.check(max_addrs, false)?;
        }
        Ok(())
    }

    /// Appends the canonical little-endian encoding of this record to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.q.to_le_bytes());
        out.extend_from_slice(&self.hash.to_le_bytes());
        out.extend_from_slice(&self.first_view.to_le_bytes());
        encode_members(&self.members, out);
    }

    /// Encodes this record into a shared [`Bytes`] buffer.
    pub fn to_bytes(&self) -> Bytes {
        let mut out = Vec::new();
        self.encode(&mut out);
        Bytes::from(out)
    }

    /// Validates a canonical wire-encoded [`GroupRecord`] (notice payload)
    /// without allocating on the heap.
    pub fn check_wire(bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() > GROUP_RECORD_WIRE_MAX {
            return Err("epoch record is longer than the wire maximum");
        }
        let mut at = 0usize;
        let epoch = read_u32(bytes, &mut at)?;
        let q = read_u64(bytes, &mut at)?;
        let hash = read_u64(bytes, &mut at)?;
        let first_view = read_u64(bytes, &mut at)?;
        if epoch == 0 && (q != 0 || hash != 0 || first_view != 0) {
            return Err("epoch 0 record has a non-zero entry position, hash, or first view");
        }
        if epoch > 0 && q == 0 {
            return Err("non-zero epoch record has entry position 0");
        }
        if first_view > LAST_VIEW {
            return Err("epoch record first view exceeds the last view");
        }
        check_members_wire(bytes, &mut at, MAX_BODY_ADDRESSES, false)?;
        if at != bytes.len() {
            return Err("bytes after the epoch record");
        }
        Ok(())
    }

    /// Decodes a canonical wire-encoded [`GroupRecord`] (at most
    /// [`MAX_BODY_ADDRESSES`] addresses per member).
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > GROUP_RECORD_WIRE_MAX {
            return Err("epoch record is longer than the wire maximum");
        }
        let mut at = 0usize;
        let rec = decode_record_from(bytes, &mut at, MAX_BODY_ADDRESSES)?;
        if at != bytes.len() {
            return Err("bytes after the epoch record");
        }
        Ok(rec)
    }
}

pub(crate) fn encode_members(members: &Members, out: &mut Vec<u8>) {
    out.push(members.len() as u8);
    for m in members.iter() {
        out.extend_from_slice(&m.node.to_le_bytes());
        out.extend_from_slice(&m.stint.to_le_bytes());
        out.push(m.addresses.len() as u8);
        for a in &m.addresses {
            out.push(a.use_kind.byte());
            out.push(a.address.len() as u8);
            out.extend_from_slice(a.address.as_bytes());
        }
    }
}

pub(crate) fn decode_record_from(
    bytes: &[u8],
    at: &mut usize,
    max_addrs: usize,
) -> Result<GroupRecord, &'static str> {
    let epoch = read_u32(bytes, at)?;
    let q = read_u64(bytes, at)?;
    let hash = read_u64(bytes, at)?;
    let first_view = read_u64(bytes, at)?;
    if epoch == 0 && (q != 0 || hash != 0 || first_view != 0) {
        return Err("epoch 0 record has a non-zero entry position, hash, or first view");
    }
    if epoch > 0 && q == 0 {
        return Err("non-zero epoch record has entry position 0");
    }
    if first_view > LAST_VIEW {
        return Err("epoch record first view exceeds the last view");
    }
    let members = decode_members_from(bytes, at, max_addrs, false)?;
    Ok(GroupRecord {
        epoch,
        q,
        hash,
        first_view,
        members,
    })
}

pub(crate) fn check_members_wire(
    bytes: &[u8],
    at: &mut usize,
    max_addrs: usize,
    require_peer: bool,
) -> Result<(), &'static str> {
    let count = usize::from(read_u8(bytes, at)?);
    if count == 0 {
        return Err("the member list is empty");
    }
    if count > usize::from(MAX_REPLICAS) {
        return Err("too many replicas");
    }
    let mut nodes = [NO_NODE; MAX_REPLICAS as usize];
    for i in 0..count {
        let node = read_u16(bytes, at)?;
        if node == NO_NODE {
            return Err("a member uses the reserved node number 65535");
        }
        if nodes[..i].contains(&node) {
            return Err("the member list names a node twice");
        }
        nodes[i] = node;
        let _stint = read_u64(bytes, at)?;
        let addr_count = usize::from(read_u8(bytes, at)?);
        if addr_count > max_addrs {
            return Err("a member lists too many addresses");
        }
        let mut seen = 0u8;
        for _ in 0..addr_count {
            let use_byte = read_u8(bytes, at)?;
            let Some(use_kind) = AddressUse::from_byte(use_byte) else {
                return Err("unknown member address use");
            };
            let bit = use_kind.bit();
            if seen & bit != 0 {
                return Err("a member lists the same address use twice");
            }
            seen |= bit;
            let len = usize::from(read_u8(bytes, at)?);
            if len == 0 || len > MAX_ADDRESS_LEN {
                return Err("a member address length is out of bounds");
            }
            let slice = read_slice(bytes, at, len)?;
            let Ok(text) = std::str::from_utf8(slice) else {
                return Err("a member address is not valid UTF-8");
            };
            if !valid_address(text) {
                return Err("a member address is malformed or longer than 128 bytes");
            }
        }
        if require_peer && seen & AddressUse::Peer.bit() == 0 {
            return Err("a member is missing its peer link address");
        }
    }
    Ok(())
}

pub(crate) fn decode_members_from(
    bytes: &[u8],
    at: &mut usize,
    max_addrs: usize,
    require_peer: bool,
) -> Result<Members, &'static str> {
    let start = *at;
    check_members_wire(bytes, at, max_addrs, require_peer)?;
    let end = *at;
    let mut cur = start;
    let count = usize::from(read_u8(bytes, &mut cur)?);
    let mut list = Vec::with_capacity(count);
    for _ in 0..count {
        let node = read_u16(bytes, &mut cur)?;
        let stint = read_u64(bytes, &mut cur)?;
        let addr_count = usize::from(read_u8(bytes, &mut cur)?);
        let mut addresses = Vec::with_capacity(addr_count);
        for _ in 0..addr_count {
            let use_byte = read_u8(bytes, &mut cur)?;
            let Some(use_kind) = AddressUse::from_byte(use_byte) else {
                return Err("unknown member address use");
            };
            let len = usize::from(read_u8(bytes, &mut cur)?);
            let slice = read_slice(bytes, &mut cur, len)?;
            let Ok(text) = std::str::from_utf8(slice) else {
                return Err("a member address is not valid UTF-8");
            };
            addresses.push(MemberAddress {
                use_kind,
                address: text.to_owned(),
            });
        }
        list.push(Member {
            node,
            stint,
            addresses,
        });
    }
    debug_assert_eq!(cur, end);
    Members::from_vec_with(list, max_addrs, require_peer)
}

pub(crate) fn read_slice<'a>(
    bytes: &'a [u8],
    at: &mut usize,
    len: usize,
) -> Result<&'a [u8], &'static str> {
    let Some(next) = at.checked_add(len) else {
        return Err("record cut short");
    };
    let Some(slice) = bytes.get(*at..next) else {
        return Err("record cut short");
    };
    *at = next;
    Ok(slice)
}

pub(crate) fn read_u8(bytes: &[u8], at: &mut usize) -> Result<u8, &'static str> {
    Ok(read_slice(bytes, at, 1)?[0])
}

pub(crate) fn read_u16(bytes: &[u8], at: &mut usize) -> Result<u16, &'static str> {
    let s = read_slice(bytes, at, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32(bytes: &[u8], at: &mut usize) -> Result<u32, &'static str> {
    let s = read_slice(bytes, at, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64(bytes: &[u8], at: &mut usize) -> Result<u64, &'static str> {
    let s = read_slice(bytes, at, 8)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(s);
    Ok(u64::from_le_bytes(buf))
}

/// Computes the chain hash of `header`, setting bit 31 of `count` in the hash
/// input when `marked` is `true` so stripping the group-entry flag breaks the
/// hash chain.
#[inline]
pub fn header_hash(header: &BatchHeader, marked: bool) -> u64 {
    batch_header_hash(header, marked)
}

/// Encodes a standalone format-2 group-entry batch with flag bit 0 set and
/// exactly one record payload, returning its marked chain hash.
pub fn encode_marked_batch(
    out: &mut Vec<u8>,
    first: u64,
    view: u64,
    parent: u64,
    record: &[u8],
) -> u64 {
    zr_wal::batch::encode_marked_batch(out, Lsn(first), view, parent, record)
}

/// Kind tag carried in a membership-change [`EntryBody`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChangeKind {
    /// Add one new member at the end of the list (tag `1`).
    Add = 1,
    /// Remove one existing member, keeping the rest in order (tag `2`).
    Remove = 2,
    /// Replace one existing member in place with a new node number (tag `3`).
    Replace = 3,
    /// Change the advertised addresses of one existing member (tag `4`).
    NewAddress = 4,
}

impl ChangeKind {
    /// Canonical wire byte for this change kind.
    #[inline]
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// Parses a wire byte into a [`ChangeKind`].
    #[inline]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Add),
            2 => Some(Self::Remove),
            3 => Some(Self::Replace),
            4 => Some(Self::NewAddress),
            _ => None,
        }
    }
}

/// Decoded payload of a membership-change group record inside a marked batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryBody {
    /// Operator-facing change kind matching the one-step list transition.
    pub kind: ChangeKind,
    /// Epoch created by this entry (`writer_epoch + 1`, always `>= 1`).
    pub epoch: u32,
    /// First view number of `epoch` (strictly above the entry batch's view).
    pub first_view: u64,
    /// Ordered member list of `epoch` (1 to 3 addresses per member, peer use required).
    pub members: Members,
}

impl EntryBody {
    /// Appends the canonical little-endian encoding of this entry body to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind.byte());
        out.push(0);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.first_view.to_le_bytes());
        encode_members(&self.members, out);
    }

    /// Encodes this entry body into a fresh byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Decodes and validates an [`EntryBody`] from exact bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() || bytes.len() > ENTRY_BODY_MAX {
            return Err("entry body length is out of bounds");
        }
        let mut at = 0usize;
        let kind_byte = read_u8(bytes, &mut at)?;
        let Some(kind) = ChangeKind::from_byte(kind_byte) else {
            return Err("unknown entry change kind");
        };
        if read_u8(bytes, &mut at)? != 0 || read_u16(bytes, &mut at)? != 0 {
            return Err("reserved zero bytes in entry body are non-zero");
        }
        if read_u32(bytes, &mut at)? != 0 {
            return Err("entry body carries unsupported settings");
        }
        let epoch = read_u32(bytes, &mut at)?;
        if epoch == 0 {
            return Err("entry body epoch cannot be 0");
        }
        let first_view = read_u64(bytes, &mut at)?;
        if first_view > LAST_VIEW {
            return Err("entry body first view exceeds the last view");
        }
        let members = decode_members_from(bytes, &mut at, MAX_BODY_ADDRESSES, true)?;
        if at != bytes.len() {
            return Err("bytes after the entry body");
        }
        Ok(Self {
            kind,
            epoch,
            first_view,
            members,
        })
    }

    /// Checks that this entry transitions `current` by one valid step and names
    /// a valid `first_view` strictly above `batch_view` mapping to a member
    /// common to both lists (by node and stint).
    pub fn check_one_step(&self, current: &Members, batch_view: u64) -> Result<(), &'static str> {
        if self.first_view <= batch_view || self.first_view > LAST_VIEW {
            return Err("entry first view is not strictly above the batch view");
        }
        let first_primary = self.members.primary_of(self.first_view);
        let Some(new_pos) = self.members.position_of_node(first_primary) else {
            return Err("entry first view primary is not in the new list");
        };
        let fp_stint = self.members.as_slice()[new_pos].stint;
        if current.position_of(first_primary, fp_stint).is_none() {
            return Err("entry first view primary is not common to both lists");
        }
        let old = current.as_slice();
        let new = self.members.as_slice();
        match self.kind {
            ChangeKind::Add => {
                if new.len() != old.len() + 1 {
                    return Err("add entry must append exactly one member");
                }
                if old != &new[..old.len()] {
                    return Err("add entry must preserve existing members in order");
                }
                let added = &new[old.len()];
                if added.stint == 0 {
                    return Err("added member stint must be non-zero");
                }
                if current.position_of_node(added.node).is_some() {
                    return Err("added node number is already a present member");
                }
            }
            ChangeKind::Remove => {
                if old.len() < 2 || new.len() + 1 != old.len() {
                    return Err(
                        "remove entry must drop exactly one member from a list of at least two",
                    );
                }
                let mut skipped = false;
                let mut j = 0usize;
                for m in old {
                    if j < new.len() && m == &new[j] {
                        j += 1;
                    } else if !skipped {
                        skipped = true;
                    } else {
                        return Err("remove entry alters more than one member");
                    }
                }
                if !skipped || j != new.len() {
                    return Err("remove entry does not drop one member in order");
                }
            }
            ChangeKind::Replace => {
                if old.len() < 2 || new.len() != old.len() {
                    return Err("replace entry requires at least two members and equal length");
                }
                let mut diff = None;
                for i in 0..old.len() {
                    if old[i] != new[i] {
                        if diff.is_some() {
                            return Err("replace entry alters more than one slot");
                        }
                        diff = Some(i);
                    }
                }
                let Some(idx) = diff else {
                    return Err("replace entry changes no member");
                };
                if new[idx].stint == 0 {
                    return Err("replacement member stint must be non-zero");
                }
                if current.position_of_node(new[idx].node).is_some() {
                    return Err("replacement node number is already a present member");
                }
            }
            ChangeKind::NewAddress => {
                if new.len() != old.len() {
                    return Err("new-address entry must keep the same member count");
                }
                let mut changed = 0usize;
                for i in 0..old.len() {
                    if old[i].node != new[i].node || old[i].stint != new[i].stint {
                        return Err("new-address entry cannot change node numbers or stints");
                    }
                    if old[i].addresses != new[i].addresses {
                        changed += 1;
                    }
                }
                if changed != 1 {
                    return Err("new-address entry must update exactly one member's addresses");
                }
            }
        }
        Ok(())
    }

    /// Builds the [`GroupRecord`] adopted once this entry commits at `(q, hash)`.
    pub fn into_record(self, q: u64, hash: u64) -> GroupRecord {
        GroupRecord {
            epoch: self.epoch,
            q,
            hash,
            first_view: self.first_view,
            members: self.members,
        }
    }
}

/// Computes the lowest view strictly above `batch_view` (and at most
/// [`LAST_VIEW`]) whose primary under `next` is `writer` (if still in `next`),
/// or otherwise the first member of `next` also present in `current` by
/// `(node, stint)`.
pub fn compute_first_view(
    current: &Members,
    next: &Members,
    writer: u16,
    batch_view: u64,
) -> Option<u64> {
    let wanted_pos = if let Some(pos) = next.position_of_node(writer)
        && current
            .position_of(writer, next.as_slice()[pos].stint)
            .is_some()
    {
        pos
    } else {
        next.iter()
            .position(|m| current.position_of(m.node, m.stint).is_some())?
    };
    let start = batch_view.checked_add(1)?;
    let n = next.len() as u64;
    let rem = start % n;
    let target = wanted_pos as u64;
    let delta = (target + n - rem) % n;
    let view = start.checked_add(delta)?;
    (view <= LAST_VIEW).then_some(view)
}

/// Encodes a complete standalone marked group-entry batch wrapping `body` in a
/// version-1 group record (flags `0x04`) stamped with `at`, returning its
/// marked chain hash.
pub fn encode_group_entry_batch(
    out: &mut Vec<u8>,
    first: u64,
    view: u64,
    parent: u64,
    at: Timestamp,
    body: &EntryBody,
) -> Result<u64, &'static str> {
    let encoded_body = body.to_bytes();
    if encoded_body.len() > ENTRY_BODY_MAX {
        return Err("entry body exceeds maximum length");
    }
    let mut rec = Vec::with_capacity(12 + encoded_body.len());
    put_group_record(&mut rec, at, &encoded_body)
        .map_err(|_| "entry body could not be encoded as a group record")?;
    Ok(encode_marked_batch(out, first, view, parent, &rec))
}

/// Parses and checks a standalone marked group-entry batch frame, verifying its
/// header mark, checksum, single version-1 group record (flags `0x04`), and
/// canonical [`EntryBody`].
pub fn parse_marked_batch_body(
    frame: &[u8],
) -> Result<(BatchHeader, Timestamp, EntryBody), &'static str> {
    let (header, marked) = check_replica_batch(frame).map_err(|e| e.0)?;
    if !marked || header.count != 1 {
        return Err("batch is not a single-record marked group entry");
    }
    let body_slice = &frame[BATCH_HEADER..];
    let rec_len =
        u32::from_le_bytes([body_slice[0], body_slice[1], body_slice[2], body_slice[3]]) as usize;
    let payload = body_slice
        .get(4..4 + rec_len)
        .ok_or("marked batch record payload is truncated")?;
    let view = RecordView::parse(payload).map_err(|_| "marked batch record failed validation")?;
    let Some(group_body) = view.body else {
        return Err("marked batch does not hold a group record");
    };
    let entry = EntryBody::decode(group_body)?;
    Ok((header, view.at, entry))
}

/// Encodes a complete standalone incarnation-entry batch wrapping `body` in a
/// version-1 incarnation record (flag bit 4) stamped with `at`, returning its
/// incarnation chain hash (computed with bit 30 of `count` set).
pub fn encode_incarnation_entry_batch(
    out: &mut Vec<u8>,
    first: u64,
    view: u64,
    parent: u64,
    at: Timestamp,
    body: IncarnationBody,
) -> Result<u64, &'static str> {
    let mut rec = Vec::with_capacity(INCARNATION_RECORD_LEN);
    put_incarnation_record(&mut rec, at, body)
        .map_err(|_| "incarnation body could not be encoded as a record")?;
    Ok(encode_incarnation_batch(
        out,
        Lsn(first),
        view,
        parent,
        &rec,
    ))
}

/// Parses and structurally validates a standalone incarnation-entry batch
/// frame: header mark [`BatchMark::Incarnation`], `count == 1`, CRC-32C, exact
/// single-record framing, version-1 record with flag bit 4 alone, fixed
/// 28-byte body, `boundary == first - 1`, and `hash == header.parent`.
pub fn parse_incarnation_batch_body(
    frame: &[u8],
) -> Result<(BatchHeader, Timestamp, IncarnationBody), &'static str> {
    let (header, mark) = check_replica_batch_mark(frame).map_err(|e| e.0)?;
    if mark != BatchMark::Incarnation || header.count != 1 {
        return Err("batch is not a single-record incarnation entry");
    }
    let body_slice = &frame[BATCH_HEADER..];
    if body_slice.len() < 4 {
        return Err("incarnation batch body is truncated");
    }
    let rec_len =
        u32::from_le_bytes([body_slice[0], body_slice[1], body_slice[2], body_slice[3]]) as usize;
    if 4 + rec_len != body_slice.len() {
        return Err("incarnation batch record framing length mismatch");
    }
    let payload = &body_slice[4..4 + rec_len];
    let view =
        RecordView::parse(payload).map_err(|_| "incarnation batch record failed validation")?;
    let Some(inc) = view.incarnation else {
        return Err("incarnation batch does not hold an incarnation record");
    };
    if inc.boundary.0 != header.first.0 - 1 {
        return Err("incarnation entry boundary does not match position before batch");
    }
    if inc.hash != header.parent {
        return Err("incarnation entry hash does not match batch parent");
    }
    Ok((header, view.at, inc))
}

/// Healing mark `(view, position)` stored in a superblock group area once a
/// replica that started with no whole copy regains its anchor.
///
/// An entry `E` of the replica's epoch passes when `E.batch_view >= self.view`
/// or `E.position > self.position`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HealingMark {
    /// Lowest batch view `W` that passes (`W0` from normal primary of `W0`,
    /// `W0 + 1` otherwise).
    pub view: u64,
    /// Log head `h` reported by the answer the recovery round rested on.
    pub position: u64,
}

impl HealingMark {
    /// Builds a mark from a completed recovery round whose highest view was
    /// `view_found` and whose chosen answer reported head `head`.
    #[inline]
    pub const fn from_round(view_found: u64, head: u64, from_normal_primary: bool) -> Self {
        let view = if from_normal_primary {
            view_found
        } else {
            view_found.saturating_add(1)
        };
        Self {
            view,
            position: head,
        }
    }

    /// Whether an entry batch prepared in `batch_view` at log position
    /// `position` passes this mark (allowing R4 adoption instead of R10).
    #[inline]
    pub const fn passes(self, batch_view: u64, position: u64) -> bool {
        batch_view >= self.view || position > self.position
    }
}

/// Recovery-mark state persisted in the superblock [`GroupArea`] flags byte.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum AreaMark {
    /// Neither mark nor healing flag is set (`flags = 0`).
    #[default]
    None,
    /// Anchored after a no-whole-copy start; carries `(view, position)` (`flags = 1`).
    Mark(HealingMark),
    /// Started with no whole copy and not yet anchored (`flags = 2`).
    Healing,
}

impl AreaMark {
    /// Encoded flags byte (`0`, `1`, or `2`; bits 0 and 1 are never both set).
    #[inline]
    pub const fn flags(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Mark(_) => AREA_FLAG_MARK,
            Self::Healing => AREA_FLAG_HEALING,
        }
    }

    /// Whether the healing flag (`bit 1`) is active.
    #[inline]
    pub const fn is_healing(self) -> bool {
        matches!(self, Self::Healing)
    }

    /// Returns the stored [`HealingMark`], if set.
    #[inline]
    pub const fn mark(self) -> Option<HealingMark> {
        match self {
            Self::Mark(m) => Some(m),
            Self::None | Self::Healing => None,
        }
    }
}

/// Opaque group-area payload stored in superblock format 4 (up to
/// [`GROUP_AREA_ENCODED_MAX`] = 8,026 bytes, under [`zr_wal::GROUP_AREA_MAX`] = 8,192).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupArea {
    /// This node's membership role with respect to `record`.
    pub role: MemberRole,
    /// Recovery mark or healing flag carried across restarts.
    pub mark: AreaMark,
    /// This node's assigned node number.
    pub node: u16,
    /// This node's membership stint in this partition.
    pub stint: u64,
    /// Active epoch record.
    pub record: GroupRecord,
}

impl GroupArea {
    /// Builds a validated learner [`GroupArea`] for a freshly joining node with
    /// a non-zero `stint`.
    pub fn new_learner(node: u16, stint: u64, record: GroupRecord) -> Result<Self, &'static str> {
        if stint == 0 {
            return Err("learner stint must be non-zero");
        }
        if node == NO_NODE {
            return Err("learner uses the reserved node number 65535");
        }
        if record.members.contains_node(node) {
            return Err("joining node number is already listed as a member");
        }
        let area = Self {
            role: MemberRole::Learner,
            mark: AreaMark::None,
            node,
            stint,
            record,
        };
        area.check()?;
        Ok(area)
    }

    /// Validates all invariants of this superblock group area.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.node == NO_NODE {
            return Err("group area names the reserved node number");
        }
        self.record.check(MAX_AREA_ADDRESSES)?;
        let listed = self
            .record
            .members
            .position_of(self.node, self.stint)
            .is_some();
        match self.role {
            MemberRole::Member if !listed => {
                Err("member group area does not list this node and stint")
            }
            MemberRole::Learner | MemberRole::Retired if listed => {
                Err("learner or retired group area lists this node and stint")
            }
            _ => Ok(()),
        }
    }

    /// Appends the canonical little-endian encoding of this group area to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (mark_view, mark_pos) = match self.mark {
            AreaMark::Mark(m) => (m.view, m.position),
            AreaMark::None | AreaMark::Healing => (0, 0),
        };
        out.push(GROUP_AREA_VERSION);
        out.push(self.role.byte());
        out.push(self.mark.flags());
        out.push(0);
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.stint.to_le_bytes());
        out.extend_from_slice(&mark_view.to_le_bytes());
        out.extend_from_slice(&mark_pos.to_le_bytes());
        self.record.encode(out);
    }

    /// Encodes this group area into a shared immutable buffer for [`crate::DiskOp`].
    pub fn to_arc(&self) -> Arc<[u8]> {
        let mut out = Vec::with_capacity(GROUP_AREA_HEADER_BYTES + self.record.members.len() * 16);
        self.encode(&mut out);
        Arc::from(out)
    }

    /// Decodes and validates a canonical superblock group area.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > GROUP_AREA_ENCODED_MAX {
            return Err("group area exceeds the encoded maximum length");
        }
        let mut at = 0usize;
        if read_u8(bytes, &mut at)? != GROUP_AREA_VERSION {
            return Err("unknown group area version");
        }
        let role_byte = read_u8(bytes, &mut at)?;
        let Some(role) = MemberRole::from_byte(role_byte) else {
            return Err("unknown group area role");
        };
        let flags = read_u8(bytes, &mut at)?;
        if read_u8(bytes, &mut at)? != 0 {
            return Err("reserved zero byte in group area is non-zero");
        }
        let node = read_u16(bytes, &mut at)?;
        if read_u16(bytes, &mut at)? != 0 {
            return Err("reserved zero word in group area is non-zero");
        }
        let stint = read_u64(bytes, &mut at)?;
        let mark_view = read_u64(bytes, &mut at)?;
        let mark_pos = read_u64(bytes, &mut at)?;
        let mark = match flags {
            0 => {
                if mark_view != 0 || mark_pos != 0 {
                    return Err("unmarked group area carries non-zero mark fields");
                }
                AreaMark::None
            }
            AREA_FLAG_MARK => AreaMark::Mark(HealingMark {
                view: mark_view,
                position: mark_pos,
            }),
            AREA_FLAG_HEALING => {
                if mark_view != 0 || mark_pos != 0 {
                    return Err("healing group area carries non-zero mark fields");
                }
                AreaMark::Healing
            }
            _ => return Err("group area has invalid or combined flag bits"),
        };
        let record = decode_record_from(bytes, &mut at, MAX_AREA_ADDRESSES)?;
        if at != bytes.len() {
            return Err("bytes after the group area");
        }
        let area = Self {
            role,
            mark,
            node,
            stint,
            record,
        };
        area.check()?;
        Ok(area)
    }
}

/// A simple majority of `n` members: `n / 2 + 1`.
///
/// Examples: 1 of 1, 2 of 2, 2 of 3, 3 of 4, 3 of 5.
#[inline]
pub const fn quorum(n: usize) -> usize {
    n / 2 + 1
}

/// Recovery answers required from *other* members of an `n`-member group:
/// `n - quorum(n) + 1`.
///
/// Any view was formed by `quorum(n)` members, hence by at least
/// `quorum(n) - 1` members other than the recovering replica. `r` answers among
/// the `n - 1` others intersect every such set when `r + quorum(n) - 1 > n - 1`,
/// i.e. `r >= n - quorum(n) + 1`.
///
/// Examples: 1 of 2, 2 of 3, 2 of 4, 3 of 5.
#[inline]
pub const fn recovery_quorum(n: usize) -> usize {
    if n == 0 { 1 } else { n - quorum(n) + 1 }
}

/// Which listener a member address refers to.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AddressUse {
    /// Peer-to-peer replication links (tag `1`).
    Peer = 1,
    /// Native client protocol listener (tag `2`).
    Client = 2,
    /// Administration listener (tag `3`).
    Admin = 3,
}

impl AddressUse {
    /// Parses the wire/on-disk tag byte of an address use.
    pub const fn from_byte(byte: u8) -> Option<AddressUse> {
        match byte {
            1 => Some(AddressUse::Peer),
            2 => Some(AddressUse::Client),
            3 => Some(AddressUse::Admin),
            _ => None,
        }
    }

    /// Returns the wire/on-disk tag byte.
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// Bitmask used to enforce uniqueness of address uses within a member.
    pub(crate) const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }
}

/// Validates a member `"host:port"` address string.
///
/// Accepts IPv4 (`127.0.0.1:7000`), bracketed IPv6 (`[::1]:7000`), and RFC 1123
/// DNS hostnames (`n0.example.net:7000`) with a non-zero `u16` port, non-empty
/// and at most [`MAX_ADDRESS_LEN`] bytes with no whitespace or control bytes.
pub fn valid_address(address: &str) -> bool {
    if address.is_empty() || address.len() > MAX_ADDRESS_LEN {
        return false;
    }
    if address
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii())
    {
        return false;
    }
    let Some((host, port_str)) = address.rsplit_once(':') else {
        return false;
    };
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
    }
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()) {
        return true;
    }
    valid_hostname(host)
}

fn valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let mut all_numeric = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        if bytes.iter().any(|b| !b.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    !all_numeric
}

/// One typed network address carried for a group member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberAddress {
    /// Which listener this address reaches.
    pub use_kind: AddressUse,
    /// `"host:port"` endpoint text, 1 to [`MAX_ADDRESS_LEN`] bytes.
    pub address: String,
}

impl MemberAddress {
    /// Builds a validated member address.
    pub fn new(use_kind: AddressUse, address: impl Into<String>) -> Result<Self, &'static str> {
        let address = address.into();
        if !valid_address(&address) {
            return Err("a member address is malformed or longer than 128 bytes");
        }
        Ok(Self { use_kind, address })
    }
}

/// One member of a replication group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Operator-assigned node number (`0..=65_534`).
    pub node: u16,
    /// Membership stint in this partition (`0` for formation members, non-zero
    /// for joined replicas).
    pub stint: u64,
    /// Addresses by listener use, each use appearing at most once.
    pub addresses: Vec<MemberAddress>,
}

impl Member {
    /// Builds a formation member with stint `0` and no configured addresses.
    pub fn formation(node: u16) -> Self {
        Self {
            node,
            stint: 0,
            addresses: Vec::new(),
        }
    }

    /// Builds a member with the given node number, stint, and validated
    /// addresses.
    pub fn new(node: u16, stint: u64, addresses: Vec<MemberAddress>) -> Result<Self, &'static str> {
        let member = Self {
            node,
            stint,
            addresses,
        };
        member.check(MAX_AREA_ADDRESSES, false)?;
        Ok(member)
    }

    /// Returns the address for `use_kind`, if present.
    pub fn address(&self, use_kind: AddressUse) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.use_kind == use_kind)
            .map(|a| a.address.as_str())
    }

    /// Validates this member's node number and addresses.
    pub(crate) fn check(&self, max_addrs: usize, require_peer: bool) -> Result<(), &'static str> {
        if self.node == NO_NODE {
            return Err("a member uses the reserved node number 65535");
        }
        if self.addresses.len() > max_addrs {
            return Err("a member lists too many addresses");
        }
        let mut seen = 0u8;
        for addr in &self.addresses {
            let bit = addr.use_kind.bit();
            if seen & bit != 0 {
                return Err("a member lists the same address use twice");
            }
            seen |= bit;
            if !valid_address(&addr.address) {
                return Err("a member address is malformed or longer than 128 bytes");
            }
        }
        if require_peer && seen & AddressUse::Peer.bit() == 0 {
            return Err("a member is missing its peer link address");
        }
        Ok(())
    }
}

/// Ordered, validated list of members in one epoch (`1..=MAX_REPLICAS`).
///
/// Order is significant: a view's primary is chosen by `view % len()`. Node
/// numbers are unique and none is [`NO_NODE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Members {
    list: Vec<Member>,
}

impl Members {
    /// Builds the formation shorthand list: nodes `0..count`, stint `0`, no
    /// addresses.
    pub fn formation(count: u16) -> Result<Self, &'static str> {
        if count == 0 {
            return Err("the member list is empty");
        }
        if count > MAX_REPLICAS {
            return Err("too many replicas");
        }
        let list = (0..count).map(Member::formation).collect();
        Ok(Self { list })
    }

    /// Builds a validated member list, allowing optional addresses (up to
    /// [`MAX_AREA_ADDRESSES`] per member).
    pub fn from_vec(list: Vec<Member>) -> Result<Self, &'static str> {
        Self::from_vec_with(list, MAX_AREA_ADDRESSES, false)
    }

    pub(crate) fn from_vec_with(
        list: Vec<Member>,
        max_addrs: usize,
        require_peer: bool,
    ) -> Result<Self, &'static str> {
        if list.is_empty() {
            return Err("the member list is empty");
        }
        if list.len() > usize::from(MAX_REPLICAS) {
            return Err("too many replicas");
        }
        let mut nodes = [NO_NODE; MAX_REPLICAS as usize];
        for (i, m) in list.iter().enumerate() {
            m.check(max_addrs, require_peer)?;
            if nodes[..i].contains(&m.node) {
                return Err("the member list names a node twice");
            }
            nodes[i] = m.node;
        }
        Ok(Self { list })
    }

    /// Number of members (`1..=MAX_REPLICAS`).
    #[inline]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Always `false`: a validated [`Members`] list is never empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Ordered slice of members.
    #[inline]
    pub fn as_slice(&self) -> &[Member] {
        &self.list
    }

    /// Iterator over members in list order.
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, Member> {
        self.list.iter()
    }

    /// Majority count for this list (`quorum(self.len())`).
    #[inline]
    pub fn quorum(&self) -> usize {
        quorum(self.list.len())
    }

    /// Recovery answers required from *other* members (`n - quorum(n) + 1`).
    #[inline]
    pub fn recovery_quorum(&self) -> usize {
        recovery_quorum(self.list.len())
    }

    /// How many unavailable members this list tolerates while still reaching
    /// quorum (`len() - quorum()`).
    #[inline]
    pub fn survives(&self) -> usize {
        self.list.len() - self.quorum()
    }

    /// Node number at list position `pos`.
    #[inline]
    pub fn node(&self, pos: usize) -> u16 {
        self.list[pos].node
    }

    /// Stint at list position `pos`.
    #[inline]
    pub fn stint(&self, pos: usize) -> u64 {
        self.list[pos].stint
    }

    /// Member at list position `pos`, if in bounds.
    #[inline]
    pub fn get(&self, pos: usize) -> Option<&Member> {
        self.list.get(pos)
    }

    /// Position of `node` in this list, ignoring stint.
    #[inline]
    pub fn position_of_node(&self, node: u16) -> Option<usize> {
        self.list.iter().position(|m| m.node == node)
    }

    /// Position of `(node, stint)` in this list.
    #[inline]
    pub fn position_of(&self, node: u16, stint: u64) -> Option<usize> {
        self.list
            .iter()
            .position(|m| m.node == node && m.stint == stint)
    }

    /// Whether `node` appears in this list (with any stint).
    #[inline]
    pub fn contains_node(&self, node: u16) -> bool {
        self.position_of_node(node).is_some()
    }

    /// Node number of the primary for `view`.
    #[inline]
    pub fn primary_of(&self, view: u64) -> u16 {
        let pos = (view % self.list.len() as u64) as usize;
        self.list[pos].node
    }

    /// List position of the primary for `view`.
    #[inline]
    pub fn primary_pos(&self, view: u64) -> usize {
        (view % self.list.len() as u64) as usize
    }

    /// Address of `node` for `use_kind`, if listed and present.
    pub fn address_of(&self, node: u16, use_kind: AddressUse) -> Option<&str> {
        self.list
            .iter()
            .find(|m| m.node == node)
            .and_then(|m| m.address(use_kind))
    }

    /// Appends the canonical little-endian encoding of this member list to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        encode_members(self, out);
    }

    /// Encodes this member list into a shared [`Bytes`] buffer.
    pub fn to_bytes(&self) -> Bytes {
        let mut out = Vec::with_capacity(1 + self.list.len() * 32);
        encode_members(self, &mut out);
        Bytes::from(out)
    }

    /// Decodes a canonical little-endian member list (up to
    /// [`MAX_BODY_ADDRESSES`] addresses per member).
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut at = 0usize;
        let members = decode_members_from(bytes, &mut at, MAX_BODY_ADDRESSES, false)?;
        if at != bytes.len() {
            return Err("bytes after the member list");
        }
        Ok(members)
    }

    /// Draws a random member node number other than `me`.
    ///
    /// When the list is `0..n` and `me < n`, this makes the exact same RNG draw
    /// and selects the exact same peer as the historical `p >= me { p + 1 }`.
    pub(crate) fn pick_peer(&self, rng: &mut Rng, me: u16) -> Option<u16> {
        let me_pos = self.position_of_node(me);
        let others = self
            .list
            .len()
            .saturating_sub(usize::from(me_pos.is_some()));
        if others == 0 {
            return None;
        }
        let mut idx = rng.below(others as u64) as usize;
        if let Some(mp) = me_pos
            && idx >= mp
        {
            idx += 1;
        }
        Some(self.list[idx].node)
    }

    /// Returns the next member node number in list order after `after`,
    /// skipping `me`. If `after` is no longer in the list, starts from index 0.
    pub(crate) fn next_peer(&self, after: u16, me: u16) -> Option<u16> {
        let n = self.list.len();
        let start = self.position_of_node(after).map_or(0, |pos| (pos + 1) % n);
        for step in 0..n {
            let node = self.list[(start + step) % n].node;
            if node != me {
                return Some(node);
            }
        }
        None
    }
}

/// A single-step membership change registered at the group's primary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberChange {
    /// Add one new member (with a non-zero stint and peer address) at the end
    /// of the ordered member list.
    Add(Member),
    /// Remove the existing member matching `(node, stint)`, preserving the
    /// order of the remaining members.
    Remove {
        /// Node number to remove.
        node: u16,
        /// Exact stint of the member being removed.
        stint: u64,
    },
    /// Replace the existing member matching `(old_node, old_stint)` in place
    /// with `new` (which must carry a distinct node number and non-zero stint).
    Replace {
        /// Node number being replaced.
        old_node: u16,
        /// Exact stint of the member being replaced.
        old_stint: u64,
        /// Incoming replacement member.
        new: Member,
    },
    /// Replace the advertised addresses of the existing member `(node, stint)`.
    NewAddress {
        /// Node number whose addresses change.
        node: u16,
        /// Exact stint of that member.
        stint: u64,
        /// Replacement addresses (`1..=3`, including one peer address).
        addresses: Vec<MemberAddress>,
    },
}

impl MemberChange {
    /// Returns the wire [`ChangeKind`] for this change.
    #[inline]
    pub const fn kind(&self) -> ChangeKind {
        match self {
            Self::Add(_) => ChangeKind::Add,
            Self::Remove { .. } => ChangeKind::Remove,
            Self::Replace { .. } => ChangeKind::Replace,
            Self::NewAddress { .. } => ChangeKind::NewAddress,
        }
    }

    /// Returns the incoming learner member for `Add` and `Replace`, or `None`
    /// for `Remove` and `NewAddress`.
    #[inline]
    pub fn learner(&self) -> Option<&Member> {
        match self {
            Self::Add(m) | Self::Replace { new: m, .. } => Some(m),
            Self::Remove { .. } | Self::NewAddress { .. } => None,
        }
    }
}

/// Non-error outcome of [`crate::Replica::change`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChangeAccepted {
    /// The active epoch record already reflects the requested change by node
    /// and stint (and addresses, for [`MemberChange::NewAddress`]).
    Done,
    /// The change is registered and progressing (including idempotent repeat of
    /// the identical active registration).
    UnderWay,
}

/// Why a membership change registration or drop was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeError {
    /// This replica is not the primary in normal status.
    NotPrimary {
        /// Current primary node number, when known.
        leader: Option<u16>,
    },
    /// An earlier marked membership entry is already open above the commit
    /// point or an adoption superblock pair is in flight.
    EntryOpen,
    /// A change entry body has already been handed out to the primary's engine
    /// and cannot be replaced or dropped until the view changes or it adopts.
    HandedOut,
    /// A different membership change is already registered at this primary.
    AnotherInProgress,
    /// The group replicates blobs and membership changes are disabled until
    /// blob coordination across epochs is enabled.
    BlobsUnsupported,
    /// No view strictly above the current view up to [`crate::LAST_VIEW`] maps
    /// to the required first-view primary of the new epoch.
    LastView,
    /// The epoch counter has reached `u32::MAX`.
    EpochExhausted,
    /// The requested change would leave an empty member list.
    EmptyList,
    /// Adding another member would exceed [`crate::MAX_REPLICAS`].
    TooManyMembers,
    /// The incoming node number is already used by a present member.
    DuplicateNode,
    /// A single-member group cannot replace its only member in one step; add a
    /// replacement first and then remove the old member.
    ReplaceSoleMember,
    /// A removal leaving one member was asked of the member that would leave;
    /// ask the staying member once it leads.
    LeavingToOne,
    /// An incoming member in `Add` or `Replace` carried stint `0`.
    ZeroStint,
    /// The requested change is not a valid single step from the current list.
    NotOneStep(&'static str),
    /// A member node number or address list failed validation.
    InvalidAddress(&'static str),
    /// The requested head-hold duration exceeds [`MAX_CHANGE_HOLD`].
    InvalidHold,
    /// The resulting entry body exceeds the batch size limit.
    BodyTooLarge,
    /// A node refuses to drop a partition whose durable role is `Member`.
    DropRefusedMember,
    /// A learner refuses to drop a partition while its log may hold an
    /// acknowledged marked entry naming it with its stint.
    DropRefusedCounted {
        /// Position of the blocking marked or headerless batch above `record.q`.
        position: u64,
    },
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPrimary {
                leader: Some(leader),
            } => {
                write!(
                    f,
                    "not the primary in normal status (leader is node {leader})"
                )
            }
            Self::NotPrimary { leader: None } => f.write_str("not the primary in normal status"),
            Self::EntryOpen => f.write_str("a membership entry is already open above commit"),
            Self::HandedOut => {
                f.write_str("a membership change body has already been handed out to the engine")
            }
            Self::AnotherInProgress => {
                f.write_str("another membership change is already registered at this primary")
            }
            Self::BlobsUnsupported => {
                f.write_str("this group replicates blobs; membership changes are not enabled yet")
            }
            Self::LastView => f.write_str("the epoch has no remaining view for the next epoch"),
            Self::EpochExhausted => f.write_str("the epoch counter has reached its maximum"),
            Self::EmptyList => f.write_str("the new member list would be empty"),
            Self::TooManyMembers => f.write_str("the new member list exceeds the maximum size"),
            Self::DuplicateNode => {
                f.write_str("the incoming node number belongs to a present member")
            }
            Self::ReplaceSoleMember => f.write_str(
                "cannot replace the sole member; add a replacement and then remove the old member",
            ),
            Self::LeavingToOne => {
                f.write_str("a removal leaving one member must be asked of the member that stays")
            }
            Self::ZeroStint => f.write_str("an incoming member must have a non-zero stint"),
            Self::NotOneStep(why) | Self::InvalidAddress(why) => f.write_str(why),
            Self::InvalidHold => f.write_str("the requested hold duration exceeds 60 seconds"),
            Self::BodyTooLarge => f.write_str("the encoded entry exceeds the batch limit"),
            Self::DropRefusedMember => {
                f.write_str("cannot drop a partition while this node is a member")
            }
            Self::DropRefusedCounted { position } => write!(
                f,
                "cannot drop learner partition while entry at position {position} may have been counted"
            ),
        }
    }
}

impl std::error::Error for ChangeError {}

/// Diagnostics reported when a learner is not catching up faster than the
/// primary's write rate (`u <= w`) and cannot finish within the configured hold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NotConverging {
    /// Learner's current distance behind the primary's head, in batches (`B`).
    pub distance: u64,
    /// Observed learner catch-up rate in batches per second (`u`).
    pub learner_rate: u64,
    /// Observed primary append rate in batches per second (`w`).
    pub load_rate: u64,
    /// Estimated hold duration (`B / u`) in nanoseconds, or `None` when `u == 0`.
    pub needed_hold: Option<Nanos>,
}

/// Snapshot of a registered membership change waiting for catch-up or hand-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingChangeInfo {
    /// The registered change.
    pub change: MemberChange,
    /// The proposed next-epoch member list.
    pub proposed: Members,
    /// Configured maximum head-hold duration.
    pub hold: Nanos,
    /// Whether the primary is currently holding `submit` (`Overloaded`) for the
    /// learner to close the remaining gap.
    pub holding: bool,
    /// Highest durable log position acknowledged by the registered learner, if
    /// this change adds or replaces a member.
    pub learner_held: Option<u64>,
    /// Reported when the learner is not converging against current write load.
    pub not_converging: Option<NotConverging>,
    /// Whether the canonical `EntryBody` has been handed out to the engine.
    pub handed_out: bool,
    /// Human-readable reason holding back hand-out (for example clause-2
    /// reachability advising `replace`, or the last `change_refused` reason).
    pub blocked_reason: Option<String>,
}

/// Snapshot of an open marked membership entry waiting for both majorities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenEntryInfo {
    /// Log position `q` of the marked entry batch.
    pub position: u64,
    /// Target epoch `k + 1`.
    pub epoch: u32,
    /// Batch view in which the entry was encoded.
    pub batch_view: u64,
    /// Proposed member list `M(k + 1)`.
    pub proposed: Members,
    /// Old-list members `(node, stint)` whose acknowledged/held point is `< q`.
    pub waiting_old: Vec<(u16, u64)>,
    /// New-list members `(node, stint)` whose acknowledged/held point is `< q`.
    pub waiting_new: Vec<(u16, u64)>,
    /// Number of old-list members holding `q`.
    pub old_have: usize,
    /// Old-list majority required (`quorum(|M(k)|)`).
    pub old_need: usize,
    /// Number of new-list members holding `q`.
    pub new_have: usize,
    /// New-list majority required (`quorum(|M(k+1)|)`).
    pub new_need: usize,
}

/// Full operator-facing membership summary returned by [`crate::Replica::members`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembersInfo {
    /// Active epoch record.
    pub record: GroupRecord,
    /// This replica's node number.
    pub node: u16,
    /// This replica's membership stint.
    pub stint: u64,
    /// This replica's role with respect to `record`.
    pub role: MemberRole,
    /// Recovery mark or healing flag persisted in the group area.
    pub mark: AreaMark,
    /// How many unavailable members `record.members` tolerates (`n - quorum(n)`).
    pub survives: usize,
    /// Wait/idle reason when stalled or recovering across a mark boundary.
    pub wait_reason: Option<&'static str>,
    /// Active registered change on a primary before the entry enters the log.
    pub pending: Option<PendingChangeInfo>,
    /// Open marked entry above `commit` on a primary, once loaded.
    pub open_entry: Option<OpenEntryInfo>,
    /// Whether this replica is crossing/adopting an epoch or still loading an
    /// inherited open membership entry from disk (so `pending` and `open_entry`
    /// are not yet authoritative).
    pub settling: bool,
    /// Highest view in `record.epoch` whose log has been durably anchored in
    /// the superblock (`!recovering`), or `None` while unanchored, recovering,
    /// crossing epochs, or not a member.
    pub durable_log_view: Option<u64>,
}

/// Outcome of validating a learner join request on a target node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JoinDecision {
    /// No local partition area exists: initialize a fresh learner superblock
    /// pair with a newly drawn non-zero stint.
    Fresh,
    /// Local partition was durably retired at an epoch `<= incoming.epoch`:
    /// remove the old data and write a fresh learner superblock pair.
    ReplaceRetired,
    /// Already a learner of this partition at an epoch `<= incoming.epoch`:
    /// return the existing stint idempotently.
    ExistingLearner {
        /// Existing non-zero learner stint.
        stint: u64,
    },
}

/// Why a node refused a learner join request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinError {
    /// Requested node number is [`NO_NODE`].
    ReservedNode,
    /// The supplied group record is invalid.
    InvalidRecord(&'static str),
    /// The supplied group record already lists this node number as a member.
    ListedInRecord {
        /// Node number in the record.
        node: u16,
        /// Stint recorded for that node.
        stint: u64,
        /// Epoch of the supplied record.
        epoch: u32,
    },
    /// Existing durable superblock area has role [`MemberRole::Member`]
    /// (whether or not a recovery round is open).
    AlreadyMember {
        /// Local node number.
        node: u16,
        /// Local member stint.
        stint: u64,
        /// Local durable epoch.
        epoch: u32,
    },
    /// Existing durable superblock area holds a strictly newer epoch than
    /// the join request's record.
    NewerEpoch {
        /// Local durable epoch.
        local_epoch: u32,
        /// Epoch in the join request.
        incoming_epoch: u32,
    },
    /// Existing durable superblock area belongs to a different node number.
    WrongNode {
        /// Node number stored in the local area.
        local_node: u16,
        /// Node number requested for join.
        requested_node: u16,
    },
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedNode => f.write_str("node number 65535 is reserved"),
            Self::InvalidRecord(why) => f.write_str(why),
            Self::ListedInRecord { node, stint, epoch } => write!(
                f,
                "node {node} is already a member (stint {stint}) of epoch {epoch}"
            ),
            Self::AlreadyMember { node, stint, epoch } => write!(
                f,
                "refusing join: node {node} holds role member (stint {stint}, epoch {epoch})"
            ),
            Self::NewerEpoch {
                local_epoch,
                incoming_epoch,
            } => write!(
                f,
                "refusing join: local epoch {local_epoch} is newer than incoming epoch {incoming_epoch}"
            ),
            Self::WrongNode {
                local_node,
                requested_node,
            } => write!(
                f,
                "refusing join: local superblock belongs to node {local_node}, not {requested_node}"
            ),
        }
    }
}

impl std::error::Error for JoinError {}

/// Decides whether `node` may join a partition as a learner using `incoming`,
/// given any durable local [`GroupArea`] (`existing`).
///
/// A local area with role [`MemberRole::Member`] is always refused (even when
/// the superblock is recovering), a strictly newer local epoch is always
/// refused, and an incoming record that already lists `node` is refused.
pub fn check_join(
    node: u16,
    existing: Option<&GroupArea>,
    incoming: &GroupRecord,
) -> Result<JoinDecision, JoinError> {
    if node == NO_NODE {
        return Err(JoinError::ReservedNode);
    }
    incoming
        .check(MAX_AREA_ADDRESSES)
        .map_err(JoinError::InvalidRecord)?;
    if let Some(area) = existing {
        if area.node != node {
            return Err(JoinError::WrongNode {
                local_node: area.node,
                requested_node: node,
            });
        }
        if area.role == MemberRole::Member {
            return Err(JoinError::AlreadyMember {
                node: area.node,
                stint: area.stint,
                epoch: area.record.epoch,
            });
        }
        if area.record.epoch > incoming.epoch {
            return Err(JoinError::NewerEpoch {
                local_epoch: area.record.epoch,
                incoming_epoch: incoming.epoch,
            });
        }
    }
    if let Some(pos) = incoming.members.position_of_node(node) {
        return Err(JoinError::ListedInRecord {
            node,
            stint: incoming.members.stint(pos),
            epoch: incoming.epoch,
        });
    }
    match existing {
        None => Ok(JoinDecision::Fresh),
        Some(area) if area.role == MemberRole::Learner => {
            if area.stint == 0 {
                return Err(JoinError::InvalidRecord("existing learner stint is zero"));
            }
            Ok(JoinDecision::ExistingLearner { stint: area.stint })
        }
        Some(_) => Ok(JoinDecision::ReplaceRetired),
    }
}

/// Stateless epoch-notice responder for a retired partition directory.
///
/// Once a replica emits [`crate::Output::Retired`], the runtime may stop and
/// drop the [`crate::Replica`], its log, and its timers, keeping only the
/// durable [`GroupArea`]. Returns a [`crate::Body::Epoch`] notice carrying the
/// retired record when `area.role == MemberRole::Retired`, the cluster and
/// partition match, the sender is neither `area.node` nor [`NO_NODE`], and
/// `message.epoch < area.record.epoch`; returns `None` otherwise.
pub fn retired_notice(
    cluster_id: u64,
    partition: u32,
    area: &GroupArea,
    message: &crate::message::Message,
) -> Option<crate::message::Message> {
    if area.role != MemberRole::Retired
        || area.node == NO_NODE
        || message.cluster_id != cluster_id
        || message.partition != partition
        || message.from == area.node
        || message.from == NO_NODE
        || message.epoch >= area.record.epoch
    {
        return None;
    }
    Some(crate::message::Message {
        cluster_id,
        partition,
        from: area.node,
        epoch: area.record.epoch,
        stint: area.stint,
        view: area.record.first_view,
        body: crate::message::Body::Epoch {
            record: area.record.to_bytes(),
        },
    })
}

/// Why a change is refused on a group formed with the address-less shorthand
/// (issue #252).
const SHORTHAND_GROUP_CANNOT_CHANGE: &str = "this group was formed with the address-less \
     shorthand (GroupConfig::new without with_formation_members), so its members have no peer \
     link addresses and no member can be added, removed, replaced or re-addressed; form the group \
     with GroupConfig::with_formation_members naming every member's peer address";

/// Validates and applies `change` to `current` as a single step for primary
/// `me`, returning either `Ok(None)` when `current` already satisfies `change`
/// or `Ok(Some(next_members))` when a new epoch entry is needed.
///
/// A group whose current members carry no peer link address (formed with the
/// shorthand) cannot change at all: the refusal names that cause and the
/// remedy.
pub(crate) fn plan_member_change(
    current: &Members,
    me: u16,
    change: &MemberChange,
) -> Result<Option<Members>, ChangeError> {
    let changes_list = match change {
        MemberChange::Add(member) => current.position_of(member.node, member.stint).is_none(),
        MemberChange::Remove { node, stint } => current.position_of(*node, *stint).is_some(),
        MemberChange::Replace {
            old_node,
            old_stint,
            ..
        } => current.position_of(*old_node, *old_stint).is_some(),
        MemberChange::NewAddress { .. } => true,
    };
    if changes_list
        && current
            .as_slice()
            .iter()
            .any(|m| !m.addresses.iter().any(|a| a.use_kind == AddressUse::Peer))
    {
        return Err(ChangeError::InvalidAddress(SHORTHAND_GROUP_CANNOT_CHANGE));
    }
    match change {
        MemberChange::Add(member) => {
            member
                .check(MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            if member.stint == 0 {
                return Err(ChangeError::ZeroStint);
            }
            if current.position_of(member.node, member.stint).is_some() {
                return Ok(None);
            }
            if current.contains_node(member.node) {
                return Err(ChangeError::DuplicateNode);
            }
            if current.len() >= usize::from(MAX_REPLICAS) {
                return Err(ChangeError::TooManyMembers);
            }
            let mut list = current.as_slice().to_vec();
            list.push(member.clone());
            let next = Members::from_vec_with(list, MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            Ok(Some(next))
        }
        MemberChange::Remove { node, stint } => {
            if *node == NO_NODE {
                return Err(ChangeError::InvalidAddress(
                    "a member uses the reserved node number 65535",
                ));
            }
            let Some(pos) = current.position_of(*node, *stint) else {
                return Ok(None);
            };
            if current.len() <= 1 {
                return Err(ChangeError::EmptyList);
            }
            if current.len() == 2 && *node == me {
                return Err(ChangeError::LeavingToOne);
            }
            let mut list = current.as_slice().to_vec();
            list.remove(pos);
            let next = Members::from_vec_with(list, MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            Ok(Some(next))
        }
        MemberChange::Replace {
            old_node,
            old_stint,
            new,
        } => {
            if *old_node == NO_NODE {
                return Err(ChangeError::InvalidAddress(
                    "a member uses the reserved node number 65535",
                ));
            }
            new.check(MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            if new.stint == 0 {
                return Err(ChangeError::ZeroStint);
            }
            let Some(pos) = current.position_of(*old_node, *old_stint) else {
                if current.position_of(new.node, new.stint).is_some() {
                    return Ok(None);
                }
                return Err(ChangeError::NotOneStep(
                    "the member to replace is not in the current list with that stint",
                ));
            };
            if current.len() <= 1 {
                return Err(ChangeError::ReplaceSoleMember);
            }
            if current.contains_node(new.node) {
                return Err(ChangeError::DuplicateNode);
            }
            let mut list = current.as_slice().to_vec();
            list[pos] = new.clone();
            let next = Members::from_vec_with(list, MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            Ok(Some(next))
        }
        MemberChange::NewAddress {
            node,
            stint,
            addresses,
        } => {
            if *node == NO_NODE {
                return Err(ChangeError::InvalidAddress(
                    "a member uses the reserved node number 65535",
                ));
            }
            let candidate = Member {
                node: *node,
                stint: *stint,
                addresses: addresses.clone(),
            };
            candidate
                .check(MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            let Some(pos) = current.position_of(*node, *stint) else {
                return Err(ChangeError::NotOneStep(
                    "the member to update is not in the current list with that stint",
                ));
            };
            if current.as_slice()[pos].addresses == *addresses {
                return Ok(None);
            }
            let mut list = current.as_slice().to_vec();
            list[pos].addresses = addresses.clone();
            let next = Members::from_vec_with(list, MAX_BODY_ADDRESSES, true)
                .map_err(ChangeError::InvalidAddress)?;
            Ok(Some(next))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shorthand_group_refuses_every_change_naming_the_cause_and_the_remedy() {
        let current = Members::formation(3).unwrap();
        let addressed = |node: u16| Member {
            node,
            stint: 7,
            addresses: vec![MemberAddress {
                use_kind: AddressUse::Peer,
                address: format!("10.0.0.{node}:7000"),
            }],
        };
        let changes = [
            MemberChange::Add(addressed(3)),
            MemberChange::Remove { node: 2, stint: 0 },
            MemberChange::Replace {
                old_node: 2,
                old_stint: 0,
                new: addressed(4),
            },
            MemberChange::NewAddress {
                node: 1,
                stint: 0,
                addresses: addressed(1).addresses,
            },
        ];
        for change in &changes {
            match plan_member_change(&current, 0, change) {
                Err(ChangeError::InvalidAddress(why)) => {
                    assert!(why.contains("address-less shorthand"), "{why}");
                    assert!(why.contains("with_formation_members"), "{why}");
                }
                other => panic!("{change:?} on a shorthand group gave {other:?}"),
            }
        }
        // A change already in effect is still answered as done.
        assert!(matches!(
            plan_member_change(&current, 0, &MemberChange::Remove { node: 9, stint: 1 }),
            Ok(None)
        ));
    }

    #[test]
    fn quorum_and_recovery_quorum_cover_odd_and_even_sizes() {
        let expected = [
            (1, 1, 1, 0),
            (2, 2, 1, 0),
            (3, 2, 2, 1),
            (4, 3, 2, 1),
            (5, 3, 3, 2),
            (6, 4, 3, 2),
            (7, 4, 4, 3),
            (15, 8, 8, 7),
        ];
        for (n, q, rq, survives) in expected {
            assert_eq!(quorum(n), q, "quorum({n})");
            assert_eq!(recovery_quorum(n), rq, "recovery_quorum({n})");
            let m = Members::formation(n as u16).unwrap();
            assert_eq!(m.quorum(), q);
            assert_eq!(m.recovery_quorum(), rq);
            assert_eq!(m.survives(), survives);
        }
    }

    #[test]
    fn members_rejects_empty_duplicate_reserved_and_oversized_lists() {
        assert!(Members::from_vec(vec![]).is_err());
        assert!(Members::from_vec(vec![Member::formation(NO_NODE)]).is_err());
        assert!(Members::from_vec(vec![Member::formation(7), Member::formation(7)]).is_err());
        let too_many: Vec<Member> = (0..=MAX_REPLICAS).map(Member::formation).collect();
        assert!(Members::from_vec(too_many).is_err());
    }

    #[test]
    fn valid_address_accepts_ipv4_ipv6_and_dns_and_rejects_malformed() {
        assert!(valid_address("127.0.0.1:7000"));
        assert!(valid_address("[::1]:7000"));
        assert!(valid_address("n0.cluster.local:9001"));
        assert!(!valid_address(""));
        assert!(!valid_address("127.0.0.1:0"));
        assert!(!valid_address("127.0.0.1:70000"));
        assert!(!valid_address("127.0.0.1"));
        assert!(!valid_address("-bad.host:7000"));
        assert!(!valid_address("bad host:7000"));
        let too_long = format!("{}.example:7000", "a".repeat(120));
        assert!(too_long.len() > MAX_ADDRESS_LEN);
        assert!(!valid_address(&too_long));
    }

    #[test]
    fn member_cycling_and_primary_use_list_order_not_node_number() {
        let m = Members::from_vec(vec![
            Member::formation(40),
            Member::formation(10),
            Member::formation(30),
            Member::formation(20),
        ])
        .unwrap();
        assert_eq!(m.primary_of(0), 40);
        assert_eq!(m.primary_of(1), 10);
        assert_eq!(m.primary_of(2), 30);
        assert_eq!(m.primary_of(3), 20);
        assert_eq!(m.primary_of(4), 40);
        assert_eq!(m.next_peer(40, 10), Some(30));
        assert_eq!(m.next_peer(30, 10), Some(20));
        assert_eq!(m.next_peer(20, 10), Some(40));
        assert_eq!(m.next_peer(99, 40), Some(10));
    }

    fn peer_member(node: u16, stint: u64, addr: &str) -> Member {
        Member {
            node,
            stint,
            addresses: vec![MemberAddress {
                use_kind: AddressUse::Peer,
                address: addr.to_owned(),
            }],
        }
    }

    #[test]
    fn group_area_layout_round_trip_and_refusals() {
        let members = Members::from_vec(vec![
            peer_member(10, 0, "127.0.0.1:7010"),
            peer_member(20, 7, "127.0.0.1:7020"),
        ])
        .unwrap();
        let rec = GroupRecord {
            epoch: 4,
            q: 55,
            hash: 0x0102_0304_0506_0708,
            first_view: 9,
            members,
        };
        for (role, node, stint, mark) in [
            (MemberRole::Member, 20, 7, AreaMark::None),
            (
                MemberRole::Member,
                10,
                0,
                AreaMark::Mark(HealingMark {
                    view: 11,
                    position: 50,
                }),
            ),
            (MemberRole::Member, 10, 0, AreaMark::Healing),
            (MemberRole::Learner, 30, 99, AreaMark::None),
            (MemberRole::Retired, 10, 5, AreaMark::None),
        ] {
            let area = GroupArea {
                role,
                mark,
                node,
                stint,
                record: rec.clone(),
            };
            let bytes = area.to_arc();
            assert_eq!(bytes[0], GROUP_AREA_VERSION);
            assert_eq!(bytes[1], role.byte());
            assert_eq!(bytes[2], mark.flags());
            assert_eq!(bytes[3], 0);
            assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), node);
            assert_eq!(&bytes[6..8], &[0, 0]);
            assert_eq!(GroupArea::decode(&bytes), Ok(area));
            for cut in 0..bytes.len() {
                assert!(GroupArea::decode(&bytes[..cut]).is_err());
            }
            let mut extra = bytes.to_vec();
            extra.push(0);
            assert!(GroupArea::decode(&extra).is_err());
        }

        // Both mark and healing bits set simultaneously (flags = 3) must fail.
        let base = GroupArea {
            role: MemberRole::Member,
            mark: AreaMark::None,
            node: 10,
            stint: 0,
            record: rec.clone(),
        }
        .to_arc();
        let mut both = base.to_vec();
        both[2] = AREA_FLAG_MARK | AREA_FLAG_HEALING;
        assert!(GroupArea::decode(&both).is_err());

        // Unmarked area with non-zero mark fields must fail.
        let mut bad_mark = base.to_vec();
        bad_mark[16] = 1;
        assert!(GroupArea::decode(&bad_mark).is_err());

        // Healing area with non-zero mark fields must fail.
        let mut bad_heal = base.to_vec();
        bad_heal[2] = AREA_FLAG_HEALING;
        bad_heal[24] = 1;
        assert!(GroupArea::decode(&bad_heal).is_err());

        // Member role whose (node, stint) is absent must fail.
        assert!(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 10,
                stint: 1,
                record: rec.clone(),
            }
            .check()
            .is_err()
        );
        // Learner role whose (node, stint) is listed must fail.
        assert!(
            GroupArea {
                role: MemberRole::Learner,
                mark: AreaMark::None,
                node: 20,
                stint: 7,
                record: rec,
            }
            .check()
            .is_err()
        );
    }

    #[test]
    fn entry_body_marked_batch_first_view_and_healing_mark_rules() {
        let old = Members::from_vec(vec![
            peer_member(10, 0, "127.0.0.1:7010"),
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
        ])
        .unwrap();
        let added = Members::from_vec(vec![
            peer_member(10, 0, "127.0.0.1:7010"),
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
            peer_member(40, 1, "127.0.0.1:7040"),
        ])
        .unwrap();
        let fv = compute_first_view(&old, &added, 20, 5).unwrap();
        assert!(fv > 5);
        assert_eq!(added.primary_of(fv), 20);
        let body = EntryBody {
            kind: ChangeKind::Add,
            epoch: 1,
            first_view: fv,
            members: added.clone(),
        };
        body.check_one_step(&old, 5).unwrap();
        assert!(body.check_one_step(&old, fv).is_err());

        let mut frame = Vec::new();
        let hash =
            encode_group_entry_batch(&mut frame, 12, 5, 0x99, Timestamp(777), &body).unwrap();
        let (hdr, marked) = check_replica_batch(&frame).unwrap();
        assert!(marked);
        assert_eq!(header_hash(&hdr, true), hash);
        assert_ne!(hdr.hash(), hash);
        let (ph, at, parsed) = parse_marked_batch_body(&frame).unwrap();
        assert_eq!(ph, hdr);
        assert_eq!(at, Timestamp(777));
        assert_eq!(parsed, body);

        // Writer removed: first_view maps to first common member in new list.
        let removed = Members::from_vec(vec![
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
        ])
        .unwrap();
        let fv_rem = compute_first_view(&old, &removed, 10, 4).unwrap();
        assert_eq!(removed.primary_of(fv_rem), 20);
        assert_eq!(fv_rem, 6);

        // Replace N by N is refused.
        let same_node = Members::from_vec(vec![
            peer_member(10, 99, "127.0.0.1:7010"),
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
        ])
        .unwrap();
        let bad_replace = EntryBody {
            kind: ChangeKind::Replace,
            epoch: 1,
            first_view: 7,
            members: same_node,
        };
        assert!(bad_replace.check_one_step(&old, 5).is_err());

        // HealingMark edge checks.
        let m_primary = HealingMark::from_round(10, 50, true);
        assert_eq!(
            m_primary,
            HealingMark {
                view: 10,
                position: 50
            }
        );
        assert!(m_primary.passes(10, 50));
        assert!(!m_primary.passes(9, 50));
        assert!(m_primary.passes(1, 51));

        let m_other = HealingMark::from_round(10, 50, false);
        assert_eq!(
            m_other,
            HealingMark {
                view: 11,
                position: 50
            }
        );
        assert!(!m_other.passes(10, 50));
        assert!(m_other.passes(11, 50));
        assert!(m_other.passes(1, 51));

        // B20: Add and Replace reject stint == 0 for the newly introduced member.
        let add_zero_stint = Members::from_vec(vec![
            peer_member(10, 0, "127.0.0.1:7010"),
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
            peer_member(40, 0, "127.0.0.1:7040"),
        ])
        .unwrap();
        let bad_add_stint = EntryBody {
            kind: ChangeKind::Add,
            epoch: 1,
            first_view: compute_first_view(&old, &add_zero_stint, 20, 5).unwrap(),
            members: add_zero_stint,
        };
        assert!(bad_add_stint.check_one_step(&old, 5).is_err());

        let rep_zero_stint = Members::from_vec(vec![
            peer_member(40, 0, "127.0.0.1:7040"),
            peer_member(20, 0, "127.0.0.1:7020"),
            peer_member(30, 0, "127.0.0.1:7030"),
        ])
        .unwrap();
        let bad_rep_stint = EntryBody {
            kind: ChangeKind::Replace,
            epoch: 1,
            first_view: compute_first_view(&old, &rep_zero_stint, 20, 5).unwrap(),
            members: rep_zero_stint,
        };
        assert!(bad_rep_stint.check_one_step(&old, 5).is_err());

        // N2: reject all-numeric pseudo-IPv4 hostnames and leading-zero ports.
        assert!(!valid_address("1234.56.78.90:7000"));
        assert!(!valid_address("12345:7000"));
        assert!(!valid_address("127.0.0.1:07000"));
        assert!(valid_address("127.0.0.1:7000"));
        assert!(valid_address("n1.example.test:7000"));
        assert!(valid_address("[::1]:7000"));
    }
}
