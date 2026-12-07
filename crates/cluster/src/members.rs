//! Group member lists and quorum calculations.
//!
//! Each partition's replication group runs over an ordered list of up to
//! [`MAX_REPLICAS`] members. A node is identified by its operator-assigned
//! `u16` node number (0 to 65,534; [`NO_NODE`] is reserved for "no node"). A
//! replica's membership in a partition is identified by `(node, stint)`, where
//! formation members carry stint `0` and later joins draw a non-zero `u64`
//! stint. Inside the replica state machine every per-member table is indexed by
//! position in the ordered list, never by node number.

use std::net::IpAddr;

use bytes::Bytes;
use zr_base::{Rng, batch_chain_hash, crc32c};
use zr_core::Lsn;
use zr_wal::batch::{BATCH_HEADER, BatchError, BatchHeader, check_batch, decode_batch_header};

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

/// Batch header flag bit 0: marks a standalone membership-change entry batch.
pub const BATCH_FLAG_GROUP: u32 = 1 << 0;

/// Batch header flag bit 1: reserved for incarnation entries and refused here.
pub const BATCH_FLAG_INCARNATION_RESERVED: u32 = 1 << 1;

/// Magic bytes of a standalone format-2 batch frame header.
const BATCH_V2_MAGIC: [u8; 4] = *b"ZRB2";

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
    if marked {
        batch_chain_hash(
            header.parent,
            header.view,
            header.first.0,
            header.count | (1u32 << 31),
            header.body_crc,
        )
    } else {
        header.hash()
    }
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
    let body_len = (4 + record.len()) as u32;
    let start = out.len();
    out.resize(start + BATCH_HEADER, 0);
    out.extend_from_slice(&(record.len() as u32).to_le_bytes());
    out.extend_from_slice(record);
    let body_crc = crc32c(&out[start + BATCH_HEADER..]);
    let h = &mut out[start..start + BATCH_HEADER];
    h[0..4].copy_from_slice(&BATCH_V2_MAGIC);
    h[4..8].copy_from_slice(&1u32.to_le_bytes());
    h[8..16].copy_from_slice(&first.to_le_bytes());
    h[16..24].copy_from_slice(&view.to_le_bytes());
    h[24..32].copy_from_slice(&parent.to_le_bytes());
    h[32..36].copy_from_slice(&body_len.to_le_bytes());
    h[36..40].copy_from_slice(&body_crc.to_le_bytes());
    h[40..44].copy_from_slice(&BATCH_FLAG_GROUP.to_le_bytes());
    let check = crc32c(&h[..44]);
    h[44..48].copy_from_slice(&check.to_le_bytes());
    batch_chain_hash(parent, view, first, 1u32 | (1u32 << 31), body_crc)
}

/// Decodes the header of a standalone replica batch frame, returning
/// `(header, marked)` where `marked` indicates flag bit 0 (group entry).
/// Reserved bit 1 and bits 2..15 remain refused.
pub fn decode_replica_batch_header(bytes: &[u8]) -> Result<(BatchHeader, bool), BatchError> {
    if bytes.len() < BATCH_HEADER {
        return Err(BatchError("shorter than a batch header"));
    }
    let flags = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    let low = flags & 0xffff;
    if low == 0 {
        return decode_batch_header(bytes).map(|h| (h, false));
    }
    if low != BATCH_FLAG_GROUP {
        return Err(BatchError(
            "batch header has flags this version does not know",
        ));
    }
    if bytes[0..4] != BATCH_V2_MAGIC {
        return Err(BatchError("not a batch header"));
    }
    let stored = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
    if crc32c(&bytes[..44]) != stored {
        return Err(BatchError("batch header fails its checksum"));
    }
    if (flags >> 16) != 0 {
        return Err(BatchError("a batch on its own names padding"));
    }
    let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let first = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let view = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let parent = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let body_len = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    let body_crc = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
    if first == 0 {
        return Err(BatchError("batch at position 0"));
    }
    if count != 1 {
        return Err(BatchError("a marked entry batch must hold one record"));
    }
    if first.checked_add(u64::from(count)).is_none() {
        return Err(BatchError("batch runs past the last position"));
    }
    Ok((
        BatchHeader {
            first: Lsn(first),
            count,
            view,
            parent,
            body_len,
            body_crc,
        },
        true,
    ))
}

/// Verifies a standalone replica batch frame (header, length, body CRC, and
/// record framing), returning `(header, marked)`.
pub fn check_replica_batch(bytes: &[u8]) -> Result<(BatchHeader, bool), BatchError> {
    let (h, marked) = decode_replica_batch_header(bytes)?;
    if !marked {
        return check_batch(bytes).map(|hdr| (hdr, false));
    }
    if bytes.len() != h.len() {
        return Err(BatchError("batch is not as long as its header says"));
    }
    let body = &bytes[BATCH_HEADER..];
    if crc32c(body) != h.body_crc {
        return Err(BatchError("batch body fails its checksum"));
    }
    if body.len() < 4 {
        return Err(BatchError("batch body does not hold its records"));
    }
    let rec_len = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if 4usize.checked_add(rec_len) != Some(body.len()) {
        return Err(BatchError("batch body does not hold its records"));
    }
    Ok((h, true))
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
/// Accepts IPv4 (`1.2.3.4:7000`), bracketed IPv6 (`[::1]:7000`), and RFC 1123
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
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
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
    }
    true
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
