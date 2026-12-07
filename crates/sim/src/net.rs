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

    /// A network profile modelling transport switching: no random loss or
    /// duplication, with periodic holds up to the 100 ms hand-over bound.
    pub fn switching() -> NetFaults {
        NetFaults {
            latency: (50_000, 500_000),
            drop: (0, 1),
            duplicate: (0, 1),
            hold: (1, 20),
            max_hold: 100_000_000,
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

/// Maps the leading message tag byte to its traffic lane: `0` protocol,
/// `1` control, `2` bulk.
const fn traffic_lane(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    match bytes[0] {
        7 | 8 | 9 | 14 | 64 | 65 | 66 | 68 | 69 | 70 => 1,
        10 | 13 | 67 => 2,
        _ => 0,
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
    /// Independent extra latency `(lo, hi)` added to control-lane messages.
    control_delay: (Nanos, Nanos),
    /// Independent extra latency `(lo, hi)` added to bulk-lane messages.
    bulk_delay: (Nanos, Nanos),
    /// When `true`, messages stay strictly FIFO within each `(from, to, lane)`.
    in_order_lanes: bool,
    /// Latest scheduled delivery time per `(from, to, lane)` when `in_order_lanes` is set.
    lane_due: Vec<[Nanos; 3]>,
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
            control_delay: (0, 0),
            bulk_delay: (0, 0),
            in_order_lanes: false,
            lane_due: Vec::new(),
        }
    }

    /// Sets an independent extra delay range `(lo, hi)` applied to bulk-lane
    /// messages (`Repair`, `InstallSnap`, and blob chunk transfers).
    pub fn set_bulk_delay(&mut self, delay: (Nanos, Nanos)) {
        self.bulk_delay = delay;
    }

    /// Sets an independent extra delay range `(lo, hi)` applied to control-lane
    /// messages (`HeadersRequest`, `Headers`, `RepairRequest`, `SnapRequest`,
    /// and blob metadata transfers).
    pub fn set_control_delay(&mut self, delay: (Nanos, Nanos)) {
        self.control_delay = delay;
    }

    /// Enforces FIFO delivery within each `(from, to, lane)` while still
    /// allowing protocol, control, and bulk lanes to reorder relative to one
    /// another. Holds release a lane's messages strictly in send order.
    pub fn set_in_order_lanes(&mut self, enabled: bool) {
        self.in_order_lanes = enabled;
        if enabled {
            let needed = self.n.saturating_mul(self.n);
            if self.lane_due.len() == needed {
                self.lane_due.fill([0; 3]);
            } else {
                self.lane_due = vec![[0; 3]; needed];
            }
        } else {
            self.lane_due.clear();
        }
    }

    /// Drops every message currently in flight to or from `node`, modelling the
    /// in-flight loss of a process crash without affecting other pairs. Returns
    /// how many messages were dropped.
    pub fn drop_in_flight_for(&mut self, node: u16) -> u64 {
        let mut kept = BinaryHeap::with_capacity(self.queue.len());
        let mut lost = 0u64;
        for msg in self.queue.drain() {
            if msg.from == node || msg.to == node {
                lost = lost.saturating_add(1);
            } else {
                kept.push(msg);
            }
        }
        self.queue = kept;
        self.stats.dropped = self.stats.dropped.saturating_add(lost);
        let target = usize::from(node);
        if self.in_order_lanes && target < self.n {
            for other in 0..self.n {
                if let Some(slot) = self.lane_due.get_mut(target * self.n + other) {
                    *slot = [0; 3];
                }
                if let Some(slot) = self.lane_due.get_mut(other * self.n + target) {
                    *slot = [0; 3];
                }
            }
        }
        lost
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
                delay = delay.saturating_add(self.rng.range(1, self.faults.max_hold));
            }
            let lane = traffic_lane(&bytes);
            let extra = match lane {
                1 => self.control_delay,
                2 => self.bulk_delay,
                _ => (0, 0),
            };
            if extra.0 > 0 || extra.1 > 0 {
                let elo = extra.0;
                delay = delay.saturating_add(self.rng.range(elo, extra.1.max(elo)));
            }
            let mut due = now.saturating_add(delay);
            if self.in_order_lanes {
                let slot = from as usize * self.n + to as usize;
                if let Some(prev) = self.lane_due.get_mut(slot) {
                    if due < prev[lane] {
                        due = prev[lane];
                    }
                    prev[lane] = due;
                }
            }
            self.seq += 1;
            self.queue.push(InFlight {
                due,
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

    #[test]
    fn switching_profile_holds_lanes_in_order_and_delays_control_and_bulk() {
        let faults = NetFaults::switching();
        assert_eq!(faults.drop, (0, 1));
        assert_eq!(faults.duplicate, (0, 1));
        assert_eq!(faults.max_hold, 100_000_000);

        let mut net = SimNet::new(99, 2, faults);
        net.set_in_order_lanes(true);
        net.set_control_delay((5_000_000, 10_000_000));
        net.set_bulk_delay((20_000_000, 40_000_000));

        let make = |tag: u8, seq: u64| {
            let mut v = vec![0u8; 16];
            v[0] = tag;
            v[8..16].copy_from_slice(&seq.to_le_bytes());
            Bytes::from(v)
        };
        for seq in 0..40u64 {
            net.send(seq * 10_000, 0, 1, 1, make(10, seq)); // bulk
            net.send(seq * 10_000, 0, 1, 1, make(7, seq)); // control
            net.send(seq * 10_000, 0, 1, 1, make(1, seq)); // protocol
        }
        let delivered = drain(&mut net, Nanos::MAX);
        assert_eq!(delivered.len(), 120);
        assert_eq!(net.stats().dropped, 0);
        assert_eq!(net.stats().duplicated, 0);
        assert!(net.stats().held > 0);

        let mut by_lane: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut first_proto_pos = None;
        let mut first_bulk_pos = None;
        for (pos, (_, _, _, bytes)) in delivered.iter().enumerate() {
            let lane = traffic_lane(bytes);
            let seq = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
            by_lane[lane].push(seq);
            if lane == 0 && first_proto_pos.is_none() {
                first_proto_pos = Some(pos);
            }
            if lane == 2 && first_bulk_pos.is_none() {
                first_bulk_pos = Some(pos);
            }
        }
        let expected: Vec<u64> = (0..40).collect();
        assert_eq!(by_lane[0], expected);
        assert_eq!(by_lane[1], expected);
        assert_eq!(by_lane[2], expected);
        assert!(
            first_proto_pos.unwrap() < first_bulk_pos.unwrap(),
            "protocol passes delayed bulk across lanes"
        );
    }

    #[test]
    fn drop_in_flight_for_drops_only_crashed_node() {
        let mut net = SimNet::new(11, 3, NetFaults::switching());
        net.set_in_order_lanes(true);
        net.send(0, 0, 1, 1, Bytes::from_static(b"\x01a"));
        net.send(0, 1, 0, 1, Bytes::from_static(b"\x01b"));
        net.send(0, 1, 2, 1, Bytes::from_static(b"\x01c"));
        let lost = net.drop_in_flight_for(0);
        assert_eq!(lost, 2);
        let kept = drain(&mut net, Nanos::MAX);
        assert_eq!(kept, vec![(1, 2, 1, Bytes::from_static(b"\x01c"))]);
    }
}
