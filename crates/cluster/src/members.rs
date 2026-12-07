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

use zr_base::Rng;

use crate::config::MAX_REPLICAS;

/// Reserved node number meaning "no node".
pub const NO_NODE: u16 = u16::MAX;

/// Maximum encoded length of one `"host:port"` address in bytes.
pub const MAX_ADDRESS_LEN: usize = 128;

/// Maximum addresses carried for one member in an entry body or epoch notice.
pub const MAX_BODY_ADDRESSES: usize = 3;

/// Maximum addresses carried for one member in a superblock group area.
pub const MAX_AREA_ADDRESSES: usize = 4;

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
