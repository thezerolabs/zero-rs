//! QUIC endpoints that share one UDP port, one on each thread of a server.

use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::Duration;

use quinn_proto as quinn;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac};

use crate::error::TransportError;

/// The length of the connection IDs the members issue, the protocol
/// library's usual length: six random bytes, then two that name the member.
pub(crate) const CID_LEN: usize = 8;

/// The random bytes at the start of a connection ID.
const NONCE_LEN: usize = 6;

/// The most members a group can have: as many as two bytes can name.
const MOST_MEMBERS: usize = 1 << 16;

/// Whether the long headers of `version` are read here: QUIC 1 and the
/// drafts the protocol library still speaks, which number their packet
/// types the same way.
fn known_version(version: u32) -> bool {
    version == 1 || (0xff00_001d..=0xff00_0020).contains(&version)
}

/// The QUIC endpoints of one server that share a UDP port, one for each of
/// its threads, and what they have in common.
///
/// The system hands each datagram to one of the endpoints' sockets by a
/// hash of its addresses. That keeps a connection's datagrams on one
/// endpoint until the client's address changes: when it moves to another
/// network, or a NAT gives it another port. Its datagrams then land on
/// another endpoint, which does not know the connection. So each member
/// issues connection IDs that name it, and [`QuicGroup::member_of`] reads
/// the name back: a datagram that names another member is to be passed on
/// to it. The names are masked with a secret, so the IDs of one connection
/// cannot be told to belong together by anyone else.
///
/// A client's Initial and 0-RTT packets carry an ID the client chose, so
/// they are served where they land. Its address does not change before the
/// handshake is through.
///
/// The members share the keys of their stateless resets and of their
/// address tokens, so that each can answer for the others and take their
/// tokens.
#[derive(Clone)]
pub struct QuicGroup {
    inner: Arc<Shared>,
}

struct Shared {
    members: usize,
    /// The secret that masks the members' names.
    mask: RandomState,
    reset_key: Arc<hmac::Key>,
    token_key: Arc<hkdf::Prk>,
}

impl fmt::Debug for QuicGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicGroup")
            .field("members", &self.inner.members)
            .finish_non_exhaustive()
    }
}

impl QuicGroup {
    /// A group of `members` endpoints, with new keys.
    pub fn new(members: usize) -> Result<QuicGroup, TransportError> {
        if members == 0 || members > MOST_MEMBERS {
            return Err(TransportError::Config(format!(
                "a group has 1 to {MOST_MEMBERS} members, not {members}"
            )));
        }
        let random = SystemRandom::new();
        let no_random = |_| TransportError::Config("no random bytes to make keys with".into());
        let reset_key = hmac::Key::generate(hmac::HMAC_SHA256, &random).map_err(no_random)?;
        let mut master = [0u8; 64];
        random.fill(&mut master).map_err(no_random)?;
        let token_key = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&master);
        Ok(QuicGroup {
            inner: Arc::new(Shared {
                members,
                mask: RandomState::new(),
                reset_key: Arc::new(reset_key),
                token_key: Arc::new(token_key),
            }),
        })
    }

    /// How many endpoints the group has.
    pub fn members(&self) -> usize {
        self.inner.members
    }

    /// The member a datagram is for, by the connection ID it carries, or
    /// `None` when it is to be served where it landed: it starts a
    /// connection, carries an ID no member issued, or cannot be read.
    pub fn member_of(&self, datagram: &[u8]) -> Option<usize> {
        let first = *datagram.first()?;
        let id = if first & 0x80 == 0 {
            // A short header: the ID follows the first byte, at the length
            // the members issue.
            datagram.get(1..1 + CID_LEN)?
        } else {
            // A long header: the version, then the ID with its length.
            let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
            // Initial and 0-RTT packets carry the client's own choice of ID.
            if !known_version(version) || (first >> 4) & 0x03 < 2 {
                return None;
            }
            let len = usize::from(*datagram.get(5)?);
            if len != CID_LEN {
                return None;
            }
            datagram.get(6..6 + len)?
        };
        self.owner(id)
    }

    /// The member that issued `id`, if one did.
    fn owner(&self, id: &[u8]) -> Option<usize> {
        if id.len() != CID_LEN {
            return None;
        }
        let (nonce, name) = id.split_at(NONCE_LEN);
        let name = u16::from_be_bytes([name[0], name[1]]) ^ self.mask(nonce);
        let member = usize::from(name);
        (member < self.inner.members).then_some(member)
    }

    fn mask(&self, nonce: &[u8]) -> u16 {
        self.inner.mask.hash_one(nonce) as u16
    }

    /// The connection ID generator of `member`.
    pub(crate) fn ids(&self, member: usize) -> MemberIds {
        MemberIds {
            group: self.clone(),
            member,
            random: quinn::RandomConnectionIdGenerator::new(NONCE_LEN),
        }
    }

    pub(crate) fn reset_key(&self) -> Arc<hmac::Key> {
        self.inner.reset_key.clone()
    }

    pub(crate) fn token_key(&self) -> Arc<hkdf::Prk> {
        self.inner.token_key.clone()
    }
}

/// Connection IDs that name their member: random bytes, then the member's
/// number masked with a secret hash of them.
pub(crate) struct MemberIds {
    group: QuicGroup,
    member: usize,
    random: quinn::RandomConnectionIdGenerator,
}

impl quinn::ConnectionIdGenerator for MemberIds {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let nonce = self.random.generate_cid();
        let mut id = [0u8; CID_LEN];
        id[..NONCE_LEN].copy_from_slice(&nonce);
        // The group has at most 2^16 members, so the number fits.
        let name = self.member as u16 ^ self.group.mask(&nonce);
        id[NONCE_LEN..].copy_from_slice(&name.to_be_bytes());
        quinn::ConnectionId::new(&id)
    }

    /// Spares the endpoint an answer to a datagram whose ID no member
    /// issued.
    fn validate(&self, id: &quinn::ConnectionId) -> Result<(), quinn::InvalidCid> {
        self.group.owner(id).map(|_| ()).ok_or(quinn::InvalidCid)
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use quinn::ConnectionIdGenerator;

    use super::*;

    /// A packet with a short header for `id`.
    fn short(id: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x40];
        packet.extend_from_slice(id);
        packet.extend_from_slice(&[0; 32]);
        packet
    }

    /// A packet with a long header of `kind`, for `id`.
    fn long(kind: u8, version: u32, id: &[u8]) -> Vec<u8> {
        let mut packet = vec![0xc0 | (kind << 4)];
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(id.len() as u8);
        packet.extend_from_slice(id);
        packet.push(8);
        packet.extend_from_slice(&[9; 8]);
        packet.extend_from_slice(&[0; 32]);
        packet
    }

    #[test]
    fn a_member_is_known_by_the_ids_it_issues() {
        let group = QuicGroup::new(5).unwrap();
        for member in 0..5 {
            let mut ids = group.ids(member);
            for _ in 0..100 {
                let id = ids.generate_cid();
                assert_eq!(id.len(), CID_LEN);
                assert!(ids.validate(&id).is_ok());
                assert_eq!(group.member_of(&short(&id)), Some(member));
                // Handshake packets go to the member too.
                assert_eq!(group.member_of(&long(2, 1, &id)), Some(member));
            }
        }
    }

    #[test]
    fn packets_that_start_a_connection_are_served_where_they_land() {
        let group = QuicGroup::new(4).unwrap();
        let id = group.ids(3).generate_cid();
        // Initial and 0-RTT, even with an ID a member issued, as after a
        // Retry.
        assert_eq!(group.member_of(&long(0, 1, &id)), None);
        assert_eq!(group.member_of(&long(1, 1, &id)), None);
        // A version whose packet types are not known here.
        assert_eq!(group.member_of(&long(2, 0x6b33_43cf, &id)), None);
        // IDs of another length, and datagrams too short to hold an ID.
        assert_eq!(group.member_of(&long(2, 1, &id[..4])), None);
        assert_eq!(group.member_of(&short(&id)[..CID_LEN]), None);
        assert_eq!(group.member_of(&[]), None);
        assert_eq!(group.member_of(&long(2, 1, &id)[..10]), None);
    }

    #[test]
    fn ids_no_member_issued_are_mostly_told_apart() {
        let group = QuicGroup::new(4).unwrap();
        let ids = group.ids(0);
        let mut random = quinn::RandomConnectionIdGenerator::new(CID_LEN);
        let taken = (0..10_000)
            .filter(|_| ids.validate(&random.generate_cid()).is_ok())
            .count();
        // About 4 in 65536 pass.
        assert!(taken < 20, "{taken}");
    }

    #[test]
    fn another_group_reads_the_names_differently() {
        let one = QuicGroup::new(256).unwrap();
        let other = QuicGroup::new(256).unwrap();
        let mut ids = one.ids(7);
        let differ = (0..100)
            .filter(|_| other.member_of(&short(&ids.generate_cid())) != Some(7))
            .count();
        assert!(differ > 90, "{differ}");
    }

    #[test]
    fn a_group_has_one_to_65536_members() {
        assert!(QuicGroup::new(0).is_err());
        assert!(QuicGroup::new(MOST_MEMBERS + 1).is_err());
        let group = QuicGroup::new(MOST_MEMBERS).unwrap();
        let id = group.ids(MOST_MEMBERS - 1).generate_cid();
        assert_eq!(group.member_of(&short(&id)), Some(MOST_MEMBERS - 1));
        assert_eq!(group.members(), MOST_MEMBERS);
    }
}
