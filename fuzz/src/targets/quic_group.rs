//! `fuzz_quic_group`: which endpoint of a group sharing one UDP port a QUIC
//! datagram is for ([`zr_transport::QuicGroup::member_of`]).
//!
//! The first byte picks a group of 1, 5 or 65,536 members, made once for
//! the process; the rest is the datagram. The group's answer is held to a
//! reading of the headers of RFC 9000, section 17, written here: the answer
//! must depend on nothing but the destination connection ID that reading
//! finds, so that it is the same for a short header that holds that ID and
//! nothing else, and there must be none where the reading finds no ID a
//! member could have issued. A group's answer is a member it has, every ID
//! names one in a group of 65,536, and reading a datagram allocates
//! nothing.

use std::sync::OnceLock;

use zr_transport::QuicGroup;

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// The length of the connection IDs a group's members issue, as the
/// group documents it.
const ID_LEN: usize = 8;

/// The members of the groups an input picks from.
const SIZES: [usize; 3] = [1, 5, 1 << 16];

/// What reading one datagram may allocate.
const ALLOCATIONS: Linear = Linear {
    base: 0,
    per_unit: 0,
};

fn groups() -> &'static [QuicGroup; 3] {
    static GROUPS: OnceLock<[QuicGroup; 3]> = OnceLock::new();
    GROUPS.get_or_init(|| SIZES.map(|n| QuicGroup::new(n).expect("a group of 1 to 65,536")))
}

/// The destination connection ID by which a datagram is passed to the
/// member that issued it, read as RFC 9000, section 17 lays the headers
/// out, or `None` where the datagram is served where it lands.
///
/// - A short header (the first bit 0) is followed by the ID, at the length
///   the endpoint issues.
/// - A long header (the first bit 1) is followed by the version, four bytes,
///   then the ID's length, one byte, then the ID. Only the versions whose
///   long packet types are numbered as in QUIC 1 are read: 1, and the drafts
///   29 to 34 (`quinn::DEFAULT_SUPPORTED_VERSIONS`). Of those types, Initial (0)
///   and 0-RTT (1) carry an ID the
///   client chose, and are served where they land; Handshake (2) and Retry
///   (3) carry one the server issued.
/// - An ID of another length than the members issue is no member's.
fn routed_by(datagram: &[u8]) -> Option<&[u8]> {
    let first = *datagram.first()?;
    if first & 0x80 == 0 {
        return datagram.get(1..1 + ID_LEN);
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let numbered_as_quic_1 = version == 1 || (0xff00_001d..=0xff00_0022).contains(&version);
    let packet_type = (first >> 4) & 0x03;
    if !numbered_as_quic_1 || packet_type < 2 {
        return None;
    }
    let len = usize::from(*datagram.get(5)?);
    if len != ID_LEN {
        return None;
    }
    datagram.get(6..6 + len)
}

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let at = input.below(SIZES.len());
    let datagram = input.rest();
    let group = &groups()[at];
    let (member, allocations) = counted(|| group.member_of(datagram));
    ALLOCATIONS.check("quic group allocations", allocations, datagram.len() as u64);
    if let Some(member) = member {
        assert!(
            member < group.members(),
            "member {member} of a group of {}",
            group.members()
        );
    }
    match routed_by(datagram) {
        None => assert_eq!(
            member, None,
            "the datagram {datagram:02x?} carries no ID a member issued, yet goes to member \
             {member:?}"
        ),
        Some(id) => {
            let mut short = vec![0x40];
            short.extend_from_slice(id);
            assert_eq!(
                member,
                group.member_of(&short),
                "the datagram {datagram:02x?} goes elsewhere than its ID {id:02x?} alone"
            );
            if group.members() == 1 << 16 {
                assert!(
                    member.is_some(),
                    "the ID {id:02x?} names no member of a group of 65,536"
                );
            }
        }
    }
}

/// The seeds: each kind of header, with IDs of each length that matters,
/// for each group.
pub fn seeds() -> Vec<Vec<u8>> {
    let id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let long = |first: u8, version: u32, id: &[u8]| {
        let mut datagram = vec![first];
        datagram.extend_from_slice(&version.to_be_bytes());
        datagram.push(id.len() as u8);
        datagram.extend_from_slice(id);
        datagram.push(8);
        datagram.extend_from_slice(&[9; 8]);
        datagram.extend_from_slice(&[0; 24]);
        datagram
    };
    let mut short = vec![0x41];
    short.extend_from_slice(&id);
    short.extend_from_slice(&[0; 24]);
    let datagrams = [
        short.clone(),
        short[..ID_LEN].to_vec(),
        long(0xc0, 1, &id),
        long(0xd0, 1, &id),
        long(0xe0, 1, &id),
        long(0xf0, 1, &id),
        long(0xe0, 0xff00_001d, &id),
        long(0xe0, 0xff00_0021, &id),
        long(0x80, 0, &id),
        long(0xe0, 1, &id[..4]),
        long(0xe0, 1, &[7; 20]),
        long(0xe0, 1, &id)[..10].to_vec(),
        Vec::new(),
    ];
    let mut seeds = Vec::new();
    for at in 0..SIZES.len() {
        for datagram in &datagrams {
            seeds.push(Script::new().byte(at as u8).raw(datagram).build());
        }
    }
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reading here finds the ID where RFC 9000 puts it, and none
    /// where the group serves a datagram where it lands.
    #[test]
    fn the_id_is_read_where_rfc_9000_puts_it() {
        let id: Vec<u8> = (1..=8).collect();
        let mut short = vec![0x40];
        short.extend_from_slice(&id);
        short.push(0xaa);
        assert_eq!(routed_by(&short), Some(&id[..]));
        let mut handshake = vec![0xe0, 0, 0, 0, 1, 8];
        handshake.extend_from_slice(&id);
        assert_eq!(routed_by(&handshake), Some(&id[..]));
        handshake[0] = 0xc0;
        assert_eq!(routed_by(&handshake), None, "an Initial");
        handshake[0] = 0xd0;
        assert_eq!(routed_by(&handshake), None, "a 0-RTT");
        handshake[0] = 0xf0;
        assert_eq!(routed_by(&handshake), Some(&id[..]), "a Retry");
        handshake[4] = 2;
        assert_eq!(routed_by(&handshake), None, "an unknown version");
        let draft33 = [0xe0, 0xff, 0x00, 0x00, 0x21, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(routed_by(&draft33), Some(&id[..]), "draft 33");
        let draft34 = [0xe0, 0xff, 0x00, 0x00, 0x22, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(routed_by(&draft34), Some(&id[..]), "draft 34");
        let draft35 = [0xe0, 0xff, 0x00, 0x00, 0x23, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(routed_by(&draft35), None, "draft 35");
        assert_eq!(routed_by(&short[..8]), None, "an ID cut short");
        assert_eq!(routed_by(&[]), None);
    }
}
