//! A simulated network between the nodes of a group: every message takes
//! time, and may be lost, delivered twice, held back behind messages sent
//! after it, or cut off by a partition that need not be the same both ways.
//! Every choice comes from a seeded generator.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use bytes::Bytes;
use zr_base::Rng;
use zr_core::Nanos;

/// The most messages in flight. A message sent while this many are in
/// flight is dropped, as a full queue drops it.
const IN_FLIGHT: usize = 1 << 16;

/// How the simulated network misbehaves. Chances are `(times, out of)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetFaults {
    /// The shortest and longest time a message takes. Even the shortest is
    /// at least a nanosecond: nothing arrives at the moment it was sent.
    pub latency: (Nanos, Nanos),
    /// The chance that a message is lost.
    pub drop: (u64, u64),
    /// The chance that a message arrives twice.
    pub duplicate: (u64, u64),
    /// The chance that a message is held back, so that messages sent after
    /// it on the same link may arrive first.
    pub hold: (u64, u64),
    /// The longest a message is held back, on top of its latency.
    pub max_hold: Nanos,
}

impl NetFaults {
    /// A network that loses, repeats and holds back nothing.
    pub fn none() -> NetFaults {
        NetFaults {
            latency: (50_000, 500_000),
            drop: (0, 1),
            duplicate: (0, 1),
            hold: (0, 1),
            max_hold: 0,
        }
    }
}

impl Default for NetFaults {
    /// A little of everything.
    fn default() -> NetFaults {
        NetFaults {
            latency: (50_000, 2_000_000),
            drop: (1, 50),
            duplicate: (1, 100),
            hold: (1, 20),
            max_hold: 20_000_000,
        }
    }
}

/// What the network did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    /// Messages handed to the network.
    pub sent: u64,
    /// Messages delivered, copies included.
    pub delivered: u64,
    /// Messages lost by chance.
    pub dropped: u64,
    /// Messages that arrived twice.
    pub duplicated: u64,
    /// Messages held back.
    pub held: u64,
    /// Messages lost to a partition, when sent or on the way.
    pub cut: u64,
    /// Messages lost because too many were in flight.
    pub overflow: u64,
}

struct InFlight {
    due: Nanos,
    seq: u64,
    from: u16,
    to: u16,
    /// The version of the peer protocol of the connection the bytes went
    /// over, as its hello settled it: what its receiver reads them at.
    version: u16,
    bytes: Bytes,
}

impl PartialEq for InFlight {
    fn eq(&self, other: &InFlight) -> bool {
        (self.due, self.seq) == (other.due, other.seq)
    }
}

impl Eq for InFlight {}

impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &InFlight) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InFlight {
    /// The earliest due first, and among equals the first sent, for a
    /// max-heap.
    fn cmp(&self, other: &InFlight) -> Ordering {
        (other.due, other.seq).cmp(&(self.due, self.seq))
    }
}

/// A simulated network between `n` nodes, numbered from 0.
pub struct SimNet {
    rng: Rng,
    faults: NetFaults,
    n: usize,
    /// `cut[from * n + to]`: the link from `from` to `to` drops everything.
    cut: Vec<bool>,
    queue: BinaryHeap<InFlight>,
    seq: u64,
    stats: NetStats,
}

impl SimNet {
    /// A network of `n` nodes whose every choice comes from `seed`.
    pub fn new(seed: u64, n: usize, faults: NetFaults) -> SimNet {
        SimNet {
            rng: Rng::new(seed),
            faults,
            n,
            cut: vec![false; n * n],
            queue: BinaryHeap::new(),
            seq: 0,
            stats: NetStats::default(),
        }
    }

    /// Replaces the fault settings. Messages in flight keep their times.
    pub fn set_faults(&mut self, faults: NetFaults) {
        self.faults = faults;
    }

    /// The fault settings.
    pub fn faults(&self) -> &NetFaults {
        &self.faults
    }

    /// Cuts or restores the link from `from` to `to`, one way only.
    pub fn set_cut(&mut self, from: u16, to: u16, cut: bool) {
        self.cut[from as usize * self.n + to as usize] = cut;
    }

    /// Whether the link from `from` to `to` is cut.
    pub fn is_cut(&self, from: u16, to: u16) -> bool {
        self.cut[from as usize * self.n + to as usize]
    }

    /// Restores every link.
    pub fn heal(&mut self) {
        self.cut.fill(false);
    }

    /// Whether any link is cut.
    pub fn partitioned(&self) -> bool {
        self.cut.contains(&true)
    }

    /// Sends `bytes` from `from` to `to` at time `now`, over a connection
    /// that speaks `version` of the peer protocol.
    pub fn send(&mut self, now: Nanos, from: u16, to: u16, version: u16, bytes: Bytes) {
        self.stats.sent += 1;
        if self.is_cut(from, to) {
            self.stats.cut += 1;
            return;
        }
        let (dn, dd) = self.faults.drop;
        if self.rng.chance(dn, dd) {
            self.stats.dropped += 1;
            return;
        }
        let (un, ud) = self.faults.duplicate;
        let copies = if self.rng.chance(un, ud) {
            self.stats.duplicated += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            if self.queue.len() >= IN_FLIGHT {
                self.stats.overflow += 1;
                return;
            }
            let (lo, hi) = self.faults.latency;
            let lo = lo.max(1);
            let mut delay = self.rng.range(lo, hi.max(lo));
            let (hn, hd) = self.faults.hold;
            if self.faults.max_hold > 0 && self.rng.chance(hn, hd) {
                self.stats.held += 1;
                delay += self.rng.range(1, self.faults.max_hold);
            }
            self.seq += 1;
            self.queue.push(InFlight {
                due: now + delay,
                seq: self.seq,
                from,
                to,
                version,
                bytes: bytes.clone(),
            });
        }
    }

    /// When the next message is due, if any is in flight.
    pub fn next_due(&self) -> Option<Nanos> {
        self.queue.peek().map(|m| m.due)
    }

    /// The next message due at or before `now`: from, to, the version of
    /// the connection it went over and the bytes. A message whose link was
    /// cut while it was on the way is lost.
    pub fn take_due(&mut self, now: Nanos) -> Option<(u16, u16, u16, Bytes)> {
        loop {
            if self.queue.peek()?.due > now {
                return None;
            }
            let m = self.queue.pop()?;
            if self.is_cut(m.from, m.to) {
                self.stats.cut += 1;
                continue;
            }
            self.stats.delivered += 1;
            return Some((m.from, m.to, m.version, m.bytes));
        }
    }

    /// How many messages are in flight.
    pub fn in_flight(&self) -> usize {
        self.queue.len()
    }

    /// What the network has done so far.
    pub fn stats(&self) -> &NetStats {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(net: &mut SimNet, now: Nanos) -> Vec<(u16, u16, u16, Bytes)> {
        std::iter::from_fn(|| net.take_due(now)).collect()
    }

    #[test]
    fn a_message_arrives_after_its_latency_and_never_at_once() {
        let mut net = SimNet::new(1, 2, NetFaults::none());
        net.send(100, 0, 1, 1, Bytes::from_static(b"hello"));
        assert!(net.take_due(100).is_none());
        let due = net.next_due().unwrap();
        assert!((100 + 50_000..=100 + 500_000).contains(&due));
        assert_eq!(
            drain(&mut net, due),
            vec![(0, 1, 1, Bytes::from_static(b"hello"))]
        );
    }

    #[test]
    fn a_cut_holds_one_way_only_and_drops_what_is_on_the_way() {
        let mut net = SimNet::new(2, 2, NetFaults::none());
        net.send(0, 0, 1, 1, Bytes::from_static(b"before"));
        net.set_cut(0, 1, true);
        net.send(0, 0, 1, 1, Bytes::from_static(b"during"));
        net.send(0, 1, 0, 1, Bytes::from_static(b"back"));
        let got = drain(&mut net, Nanos::MAX);
        assert_eq!(got, vec![(1, 0, 1, Bytes::from_static(b"back"))]);
        assert_eq!(net.stats().cut, 2);
        net.heal();
        net.send(0, 0, 1, 1, Bytes::from_static(b"after"));
        assert_eq!(drain(&mut net, Nanos::MAX).len(), 1);
    }

    #[test]
    fn the_version_a_message_was_written_at_arrives_with_it() {
        let mut net = SimNet::new(3, 2, NetFaults::none());
        net.send(0, 0, 1, 1, Bytes::from_static(b"old"));
        net.send(0, 1, 0, 7, Bytes::from_static(b"new"));
        let mut got = drain(&mut net, Nanos::MAX);
        got.sort();
        assert_eq!(
            got,
            vec![
                (0, 1, 1, Bytes::from_static(b"old")),
                (1, 0, 7, Bytes::from_static(b"new")),
            ]
        );
    }

    #[test]
    fn the_same_seed_loses_repeats_and_reorders_the_same_messages() {
        let run = |seed| {
            let mut net = SimNet::new(seed, 3, NetFaults::default());
            for k in 0..500u64 {
                let b = Bytes::from(k.to_le_bytes().to_vec());
                net.send(k * 1000, (k % 3) as u16, ((k + 1) % 3) as u16, 1, b);
            }
            (drain(&mut net, Nanos::MAX), net.stats().clone())
        };
        let (a, sa) = run(7);
        assert_eq!(run(7), (a.clone(), sa.clone()));
        assert!(sa.dropped > 0 && sa.duplicated > 0 && sa.held > 0);
        let order: Vec<u64> = a
            .iter()
            .map(|(_, _, _, b)| u64::from_le_bytes(b[..8].try_into().unwrap()))
            .collect();
        assert!(
            order.windows(2).any(|w| w[0] > w[1]),
            "some arrive out of order"
        );
    }
}
