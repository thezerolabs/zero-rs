//! Where a fleet's partitions are placed, and how that knowledge is kept,
//! repaired, used and changed.
//!
//! A fleet is a set of nodes formatted under one cluster identity. Each
//! partition has its own members, a few of the fleet's nodes. Every node keeps
//! a [`Table`]: for each partition, the best [`Entry`] it knows, naming that
//! partition's members and the leader last heard of. The table is a hint. Only
//! a member answers for a partition; a node that holds none refuses and names
//! what its table says, so a stale table costs a client a hop and never a
//! wrong answer.
//!
//! This module is the pure part of that, shared by the runtime, the simulator
//! and the client, so that what the simulator proves is what ships:
//! - the table's entry, its rank and its merge ([`Entry`], [`NodeEntry`],
//!   [`Table`]);
//! - the digest that repairs two tables that differ ([`Digest`], [`Entries`]);
//! - the ring that places a new fleet ([`ring`]);
//! - the leader each partition should have ([`preferred_leaders`]);
//! - the planner that evens replicas and empties nodes ([`plan`]);
//! - the next step of one replica's move ([`MoveStep`]);
//! - a client's routes and where its next request goes ([`Routes`]).
//!
//! Nothing here does I/O, reads a clock or starts a thread. Time, the cluster
//! identity and what other nodes said are passed in.

use std::fmt;

mod digest;
mod entry;
mod leaders;
mod moves;
mod plan;
mod ring;
mod routes;
mod table;

pub use digest::{
    ANSWER_FACTOR, BUCKETS, Digest, Entries, MIN_DIGEST, RANGE, answer_limit, digest_len,
};
pub use entry::{
    Address, Entry, MAX_ADDRESS, MAX_ADDRESSES, MAX_ENTRY, MAX_MEMBERS, Member, NodeEntry,
    USE_ADMIN, USE_CLIENT, USE_PEER,
};
pub use leaders::{
    DrainPlanError, Leaders, Lists, Marks, plan_drain_transfers, plan_leader_transfers,
    preferred_leaders,
};
pub use moves::{Change, JoinAnswer, Learner, MemberState, MoveStep, Step, Stop, Wait, join};
pub use plan::{Move, Plan, PlanStop, plan};
pub use ring::ring;
pub use routes::{MAX_HOPS, Route, Routes, Target};
pub use table::{Merged, NodeSlot, Slot, Source, Table};

/// A node's number in its fleet.
///
/// The operator gives each node a number from 0 to 65,534, unique within the
/// fleet; 65,535 is never a node.
pub type NodeId = u16;

/// The largest count of partitions a [`Table`] takes: 2^31.
///
/// A digest names a point in the table by one 32-bit number, a partition
/// number below this or this plus a node number, so the two never meet.
pub const MAX_PARTITIONS: u32 = 1 << 31;

/// Why bytes or values were not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlacementError {
    /// Bytes that are not an entry, digest or batch of entries in the form
    /// this version reads. The text says what was wrong.
    Malformed(&'static str),
    /// A value outside what the placement takes. The text says which.
    Invalid(&'static str),
}

impl fmt::Display for PlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlacementError::Malformed(what) => write!(f, "malformed placement bytes: {what}"),
            PlacementError::Invalid(what) => write!(f, "invalid placement value: {what}"),
        }
    }
}

impl std::error::Error for PlacementError {}

/// The 64-bit FNV-1a hash of `bytes`, with no finalizer.
///
/// It orders two entries of equal count, epoch and view (see [`Entry`]), and
/// it is the hash a [`Digest`] carries, so every node of every version must
/// compute the same value from the same bytes: it is fixed for good, and a
/// test pins its output.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = Fnv::new();
    h.write(bytes);
    h.finish()
}

/// FNV-1a over bytes given in pieces.
#[derive(Clone, Copy)]
struct Fnv(u64);

impl Fnv {
    const fn new() -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn finish(self) -> u64 {
        self.0
    }
}

/// Whether `node` may name a node: every `u16` but 65,535.
fn is_node(node: u16) -> bool {
    node != u16::MAX
}

/// How many bytes `v` takes as a variable-length integer.
fn var_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// Reads the fixed and variable-length integers of the placement's forms,
/// refusing anything past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PlacementError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(PlacementError::Malformed("ends early"))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, PlacementError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, PlacementError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, PlacementError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, PlacementError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    fn var(&mut self) -> Result<u64, PlacementError> {
        let (v, n) = crate::record::get_var(&self.bytes[self.at..])
            .ok_or(PlacementError::Malformed("a bad variable-length integer"))?;
        self.at += n;
        Ok(v)
    }

    /// A count of items each at least `least` bytes long, refused if what is
    /// left cannot hold them.
    fn count(&mut self, least: usize) -> Result<usize, PlacementError> {
        let n = self.var()?;
        let left = (self.bytes.len() - self.at) as u64;
        if n.saturating_mul(least as u64) > left {
            return Err(PlacementError::Malformed("a count larger than the bytes"));
        }
        Ok(n as usize)
    }

    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_len_matches_the_writer() {
        for v in [
            0,
            1,
            127,
            128,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut out = Vec::new();
            crate::record::put_var(&mut out, v);
            assert_eq!(var_len(v), out.len(), "{v}");
        }
    }
}
