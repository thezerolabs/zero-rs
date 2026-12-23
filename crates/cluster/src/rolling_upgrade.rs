//! Two-phase VSR superblock rolling upgrade state machine.
//!
//! Coordinates zero-downtime wire-protocol upgrades across a VSR replication
//! group without risking split-brain wire incompatibilities:
//!
//! * **Phase 1 (mixed cluster, receive both / emit old):** Replicas upgraded to
//!   version `N + 1` advertise `max_supported_ver = N + 1`, decode every wire
//!   version in `min_supported_ver..=max_supported_ver` (both `N` and `N + 1`),
//!   and continue emitting at the superblock's `active_wire_ver = N` so
//!   not-yet-upgraded peers remain fully compatible.
//! * **Phase 2 (atomic activation):** Once **all** active replicas in the VSR
//!   group confirm support for `N + 1`, each replica atomically bumps
//!   `active_wire_ver` to `N + 1` in its VSR superblock (and operators may
//!   subsequently advance `min_supported_ver` up to `active_wire_ver`).
//! * **Version refusal:** Any peer advertising `max_supported_ver <
//!   self.min_supported_ver` is cleanly refused with
//!   [`WireVersionRefusal::PeerTooOld`], mapping to
//!   [`RefusalCode::Unsupported`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zr_core::{LogError, Refusal, RefusalCode};
use zr_wal::{DELTA_WIRE_VER_CURRENT, DELTA_WIRE_VER_MIN, Superblock, SuperblockWireVersions};

use crate::message::Versions;

/// Canonical encoded byte length of [`PeerWireCaps`] (`3 * u16` little-endian).
pub const PEER_WIRE_CAPS_LEN: usize = 6;

/// Wire protocol version capabilities advertised by a replica in handshakes
/// and capability exchange.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerWireCaps {
    /// Minimum wire protocol version this replica accepts (`>= 1`).
    pub min_supported_ver: u16,
    /// Maximum wire protocol version this replica can decode and speak.
    pub max_supported_ver: u16,
    /// Wire protocol version currently active in this replica's superblock.
    pub active_wire_ver: u16,
}

impl PeerWireCaps {
    /// Default delta-streaming capabilities spanning
    /// [`DELTA_WIRE_VER_MIN`]..=[`DELTA_WIRE_VER_CURRENT`], preferring
    /// [`DELTA_WIRE_VER_CURRENT`].
    pub const DELTA_DEFAULT: PeerWireCaps = PeerWireCaps {
        min_supported_ver: DELTA_WIRE_VER_MIN,
        max_supported_ver: DELTA_WIRE_VER_CURRENT,
        active_wire_ver: DELTA_WIRE_VER_CURRENT,
    };

    /// Constructs delta-streaming capabilities requiring at least
    /// `min_supported_ver` while supporting and preferring
    /// [`DELTA_WIRE_VER_CURRENT`].
    ///
    /// Returns `None` if `min_supported_ver` falls outside
    /// `DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT`.
    pub const fn delta_with_min(min_supported_ver: u16) -> Option<PeerWireCaps> {
        if min_supported_ver < DELTA_WIRE_VER_MIN || min_supported_ver > DELTA_WIRE_VER_CURRENT {
            None
        } else {
            Self::new(
                min_supported_ver,
                DELTA_WIRE_VER_CURRENT,
                DELTA_WIRE_VER_CURRENT,
            )
        }
    }

    /// Constructs validated capabilities, returning `None` if
    /// `min_supported_ver == 0`, `min_supported_ver > max_supported_ver`, or
    /// `active_wire_ver` falls outside `min_supported_ver..=max_supported_ver`.
    pub const fn new(
        min_supported_ver: u16,
        max_supported_ver: u16,
        active_wire_ver: u16,
    ) -> Option<PeerWireCaps> {
        if min_supported_ver == 0
            || min_supported_ver > max_supported_ver
            || active_wire_ver < min_supported_ver
            || active_wire_ver > max_supported_ver
        {
            None
        } else {
            Some(PeerWireCaps {
                min_supported_ver,
                max_supported_ver,
                active_wire_ver,
            })
        }
    }

    /// Builds [`PeerWireCaps`] from a [`Versions`] range and `active_wire_ver`.
    pub const fn from_versions(versions: Versions, active_wire_ver: u16) -> Option<PeerWireCaps> {
        Self::new(versions.lowest(), versions.highest(), active_wire_ver)
    }

    /// Returns the decodable [`Versions`] range `[min_supported_ver,
    /// max_supported_ver]`.
    pub const fn versions(self) -> Option<Versions> {
        Versions::new(self.min_supported_ver, self.max_supported_ver)
    }

    /// Returns `true` when `ver` falls inside this replica's decodable range.
    pub const fn can_decode(self, ver: u16) -> bool {
        self.min_supported_ver <= ver && ver <= self.max_supported_ver
    }

    /// Returns `true` when this capability triple satisfies structural
    /// invariants (`1 <= min <= active <= max`).
    pub const fn is_valid(self) -> bool {
        Self::new(
            self.min_supported_ver,
            self.max_supported_ver,
            self.active_wire_ver,
        )
        .is_some()
    }

    /// Appends the canonical 6-byte little-endian encoding to `out`.
    pub fn encode(self, out: &mut Vec<u8>) {
        out.reserve(PEER_WIRE_CAPS_LEN);
        out.extend_from_slice(&self.min_supported_ver.to_le_bytes());
        out.extend_from_slice(&self.max_supported_ver.to_le_bytes());
        out.extend_from_slice(&self.active_wire_ver.to_le_bytes());
    }

    /// Decodes a canonical 6-byte little-endian [`PeerWireCaps`], validating
    /// all version bounds.
    pub fn decode(bytes: &[u8]) -> Option<PeerWireCaps> {
        if bytes.len() != PEER_WIRE_CAPS_LEN {
            return None;
        }
        let min_supported_ver = u16::from_le_bytes([bytes[0], bytes[1]]);
        let max_supported_ver = u16::from_le_bytes([bytes[2], bytes[3]]);
        let active_wire_ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        Self::new(min_supported_ver, max_supported_ver, active_wire_ver)
    }
}

/// Typed refusal produced when wire version compatibility or bounds checks
/// fail during a rolling upgrade.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum WireVersionRefusal {
    /// A peer's highest supported wire version is strictly below this replica's
    /// persisted `min_supported_ver`.
    PeerTooOld {
        /// Peer's advertised maximum supported wire version.
        peer_max: u16,
        /// Local persisted minimum supported wire version.
        min_supported: u16,
    },
    /// This replica's maximum supported wire version is below a peer's or
    /// superblock's required minimum/active version.
    LocalTooOld {
        /// Required wire version that exceeds this binary's capability.
        required: u16,
        /// Highest wire version supported by this binary.
        local_max: u16,
    },
    /// Advertised or requested wire version bounds are structurally invalid.
    InvalidCaps {
        /// Minimum wire version supplied.
        min_supported_ver: u16,
        /// Maximum wire version supplied.
        max_supported_ver: u16,
        /// Active wire version supplied.
        active_wire_ver: u16,
    },
}

impl WireVersionRefusal {
    /// Returns the canonical [`RefusalCode`] corresponding to this refusal.
    pub const fn refusal_code(self) -> RefusalCode {
        match self {
            WireVersionRefusal::PeerTooOld { .. } | WireVersionRefusal::LocalTooOld { .. } => {
                RefusalCode::Unsupported
            }
            WireVersionRefusal::InvalidCaps { .. } => RefusalCode::BadMessage,
        }
    }

    /// Converts this typed refusal into a [`zr_core::Refusal`].
    pub fn to_refusal(self) -> Refusal {
        Refusal::new(self.refusal_code(), self.to_string())
    }
}

impl fmt::Display for WireVersionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireVersionRefusal::PeerTooOld {
                peer_max,
                min_supported,
            } => write!(
                f,
                "peer refused: max_supported_ver {peer_max} is below min_supported_ver {min_supported}"
            ),
            WireVersionRefusal::LocalTooOld {
                required,
                local_max,
            } => write!(
                f,
                "local replica refused: max_supported_ver {local_max} is below required wire version {required}"
            ),
            WireVersionRefusal::InvalidCaps {
                min_supported_ver,
                max_supported_ver,
                active_wire_ver,
            } => write!(
                f,
                "invalid wire version capabilities: min={min_supported_ver}, active={active_wire_ver}, max={max_supported_ver}"
            ),
        }
    }
}

impl std::error::Error for WireVersionRefusal {}

/// Current phase of a replica's two-phase rolling upgrade.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum UpgradePhase {
    /// Operating at steady state where `active_wire_ver == local_max_supported`.
    Steady,
    /// Phase 1: this replica supports `target_ver` (`> active_wire_ver`),
    /// decodes both old and new versions, and continues emitting
    /// `active_wire_ver` until every active VSR member confirms `target_ver`.
    Phase1Mixed {
        /// Upgraded wire version advertised in `max_supported_ver`.
        target_ver: u16,
    },
    /// Phase 2: all active VSR members have confirmed support for `target_ver`;
    /// ready to atomically bump `active_wire_ver` in the superblock.
    Phase2Ready {
        /// Target wire version confirmed by all active group members.
        target_ver: u16,
    },
}

/// Atomic superblock wire-version transition produced by
/// [`RollingUpgradeState`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SuperblockUpgradeAction {
    /// Wire versions persisted before this transition.
    pub previous: SuperblockWireVersions,
    /// Wire versions to persist atomically into both superblock copies.
    pub next: SuperblockWireVersions,
}

/// Deterministic two-phase rolling upgrade state machine for one VSR replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollingUpgradeState {
    local_node: u16,
    local_max_supported: u16,
    persisted: SuperblockWireVersions,
    active_members: BTreeSet<u16>,
    peer_caps: BTreeMap<u16, PeerWireCaps>,
    pending_superblock: Option<SuperblockWireVersions>,
    delta_caps: PeerWireCaps,
}

impl RollingUpgradeState {
    /// Initializes rolling-upgrade tracking for `local_node` running a binary
    /// capable of wire versions up to `local_max_supported`, starting from the
    /// superblock's `persisted` bounds and current `active_members`.
    pub fn new(
        local_node: u16,
        local_max_supported: u16,
        persisted: SuperblockWireVersions,
        active_members: impl IntoIterator<Item = u16>,
    ) -> Result<RollingUpgradeState, WireVersionRefusal> {
        if SuperblockWireVersions::new(persisted.min_supported_ver, persisted.active_wire_ver)
            .is_none()
        {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: persisted.min_supported_ver,
                max_supported_ver: local_max_supported,
                active_wire_ver: persisted.active_wire_ver,
            });
        }
        if local_max_supported < persisted.active_wire_ver {
            return Err(WireVersionRefusal::LocalTooOld {
                required: persisted.active_wire_ver,
                local_max: local_max_supported,
            });
        }
        Ok(RollingUpgradeState {
            local_node,
            local_max_supported,
            persisted,
            active_members: active_members.into_iter().collect(),
            peer_caps: BTreeMap::new(),
            pending_superblock: None,
            delta_caps: PeerWireCaps::DELTA_DEFAULT,
        })
    }

    /// Returns the wire version bounds currently durable in the superblock.
    pub const fn persisted(&self) -> SuperblockWireVersions {
        self.persisted
    }

    /// Returns the persisted minimum accepted wire version.
    pub const fn min_supported_ver(&self) -> u16 {
        self.persisted.min_supported_ver
    }

    /// Returns the persisted active wire version emitted by this replica.
    pub const fn active_wire_ver(&self) -> u16 {
        self.persisted.active_wire_ver
    }

    /// Returns the highest wire version this replica binary can decode.
    pub const fn max_supported_ver(&self) -> u16 {
        self.local_max_supported
    }

    /// Returns the wire version this replica emits on outbound group messages.
    ///
    /// During Phase 1 this remains `N` (`persisted.active_wire_ver`), and once
    /// Phase 2 persists `N + 1` to the superblock it switches to `N + 1`.
    pub const fn emit_version(&self) -> u16 {
        self.persisted.active_wire_ver
    }

    /// Returns the [`Versions`] range this replica decodes on inbound peer
    /// links (`min_supported_ver..=max_supported_ver`).
    ///
    /// During Phase 1 this includes both `N` and `N + 1`.
    pub const fn decode_versions(&self) -> Versions {
        match Versions::new(self.persisted.min_supported_ver, self.local_max_supported) {
            Some(v) => v,
            None => Versions::KNOWN,
        }
    }

    /// Returns `true` when this replica accepts inbound messages encoded at
    /// `ver`.
    pub const fn can_decode(&self, ver: u16) -> bool {
        self.persisted.min_supported_ver <= ver && ver <= self.local_max_supported
    }

    /// Returns the capabilities advertised by this replica to peers.
    pub const fn local_caps(&self) -> PeerWireCaps {
        PeerWireCaps {
            min_supported_ver: self.persisted.min_supported_ver,
            max_supported_ver: self.local_max_supported,
            active_wire_ver: self.persisted.active_wire_ver,
        }
    }

    /// Returns the delta-streaming wire capabilities for this replica,
    /// decoupled from VSR superblock wire versions ([`Self::local_caps`]).
    pub const fn delta_caps(&self) -> PeerWireCaps {
        self.delta_caps
    }

    /// Replaces the delta-streaming wire capabilities independently of VSR
    /// superblock wire versions.
    pub fn set_delta_caps(&mut self, caps: PeerWireCaps) -> Result<(), WireVersionRefusal> {
        if !caps.is_valid() || caps.max_supported_ver > DELTA_WIRE_VER_CURRENT {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: caps.min_supported_ver,
                max_supported_ver: caps.max_supported_ver,
                active_wire_ver: caps.active_wire_ver,
            });
        }
        if caps.min_supported_ver < DELTA_WIRE_VER_MIN {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: caps.min_supported_ver,
                max_supported_ver: caps.max_supported_ver,
                active_wire_ver: caps.active_wire_ver,
            });
        }
        self.delta_caps = caps;
        Ok(())
    }

    /// Monotonically advances the minimum accepted delta-streaming wire version
    /// without touching VSR superblock wire versions.
    pub fn advance_delta_min_supported(&mut self, new_min: u16) -> Result<(), WireVersionRefusal> {
        if new_min < DELTA_WIRE_VER_MIN || new_min > self.delta_caps.active_wire_ver {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: new_min,
                max_supported_ver: self.delta_caps.max_supported_ver,
                active_wire_ver: self.delta_caps.active_wire_ver,
            });
        }
        if new_min > self.delta_caps.min_supported_ver {
            self.delta_caps.min_supported_ver = new_min;
        }
        Ok(())
    }

    /// Returns the currently pending superblock update, if Phase 2 or a
    /// `min_supported_ver` bump has been proposed and not yet confirmed.
    pub const fn pending_superblock(&self) -> Option<SuperblockWireVersions> {
        self.pending_superblock
    }

    /// Returns the current [`UpgradePhase`].
    pub fn phase(&self) -> UpgradePhase {
        if self.persisted.active_wire_ver >= self.local_max_supported {
            return UpgradePhase::Steady;
        }
        if let Some(target_ver) = self.group_confirmed_target()
            && target_ver > self.persisted.active_wire_ver
        {
            return UpgradePhase::Phase2Ready { target_ver };
        }
        UpgradePhase::Phase1Mixed {
            target_ver: self.local_max_supported,
        }
    }

    /// Validates a peer's advertised [`PeerWireCaps`] against this replica's
    /// persisted bounds without mutating state.
    ///
    /// Returns the negotiated wire version for the link, or a typed
    /// [`WireVersionRefusal`] (`PeerTooOld` when `caps.max_supported_ver <
    /// self.min_supported_ver`).
    pub fn check_peer(&self, caps: PeerWireCaps) -> Result<u16, WireVersionRefusal> {
        if !caps.is_valid() {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: caps.min_supported_ver,
                max_supported_ver: caps.max_supported_ver,
                active_wire_ver: caps.active_wire_ver,
            });
        }
        if caps.max_supported_ver < self.persisted.min_supported_ver {
            return Err(WireVersionRefusal::PeerTooOld {
                peer_max: caps.max_supported_ver,
                min_supported: self.persisted.min_supported_ver,
            });
        }
        if caps.min_supported_ver > self.local_max_supported {
            return Err(WireVersionRefusal::LocalTooOld {
                required: caps.min_supported_ver,
                local_max: self.local_max_supported,
            });
        }
        let low = self.persisted.min_supported_ver.max(caps.min_supported_ver);
        let high = self.local_max_supported.min(caps.max_supported_ver);
        // Stay at the group's active wire version while within the shared
        // decodable range so Phase 1 emits `N` even between upgraded pairs.
        let desired = self.persisted.active_wire_ver.max(caps.active_wire_ver);
        Ok(desired.clamp(low, high))
    }

    /// Records `caps` advertised by `peer`.
    ///
    /// Refuses incompatible peers cleanly with [`WireVersionRefusal`]. When all
    /// active replicas in the VSR group confirm support for a version higher
    /// than `active_wire_ver`, returns `Ok(Some(SuperblockUpgradeAction))`
    /// instructing the caller to atomically bump `active_wire_ver` in the
    /// superblock.
    pub fn record_peer_caps(
        &mut self,
        peer: u16,
        caps: PeerWireCaps,
    ) -> Result<Option<SuperblockUpgradeAction>, WireVersionRefusal> {
        let _ = self.check_peer(caps)?;
        if peer != self.local_node {
            self.peer_caps.insert(peer, caps);
        }
        Ok(self.maybe_plan_phase2())
    }

    /// Clears recorded capabilities for `peer` (for example after a peer
    /// disconnects or restarts before completing its handshake).
    pub fn clear_peer_caps(&mut self, peer: u16) {
        self.peer_caps.remove(&peer);
    }

    /// Returns the last recorded capabilities for `peer`.
    pub fn peer_caps(&self, peer: u16) -> Option<PeerWireCaps> {
        if peer == self.local_node {
            Some(self.local_caps())
        } else {
            self.peer_caps.get(&peer).copied()
        }
    }

    /// Updates the set of active VSR replicas (for example after a membership
    /// change), pruning stale peer entries and checking whether all remaining
    /// active members confirm a Phase 2 activation.
    pub fn set_active_members(
        &mut self,
        members: impl IntoIterator<Item = u16>,
    ) -> Option<SuperblockUpgradeAction> {
        self.active_members = members.into_iter().collect();
        self.peer_caps
            .retain(|node, _| self.active_members.contains(node));
        self.maybe_plan_phase2()
    }

    /// Returns how many active VSR group members (including this replica when
    /// active) have confirmed `max_supported_ver >= ver`.
    pub fn confirmed_count_for(&self, ver: u16) -> usize {
        self.active_members
            .iter()
            .filter(|&&node| {
                if node == self.local_node {
                    self.local_max_supported >= ver
                } else {
                    self.peer_caps
                        .get(&node)
                        .is_some_and(|c| c.max_supported_ver >= ver)
                }
            })
            .count()
    }

    const fn effective(&self) -> SuperblockWireVersions {
        match self.pending_superblock {
            Some(p) => p,
            None => self.persisted,
        }
    }

    /// Requests advancing `min_supported_ver` to `new_min` (at most
    /// `active_wire_ver`).
    ///
    /// Returns `Ok(None)` when `min_supported_ver` is already at or above
    /// `new_min`, or `Ok(Some(SuperblockUpgradeAction))` when a superblock
    /// update is required.
    pub fn advance_min_supported(
        &mut self,
        new_min: u16,
    ) -> Result<Option<SuperblockUpgradeAction>, WireVersionRefusal> {
        if new_min == 0 || new_min > self.persisted.active_wire_ver {
            return Err(WireVersionRefusal::InvalidCaps {
                min_supported_ver: new_min,
                max_supported_ver: self.local_max_supported,
                active_wire_ver: self.persisted.active_wire_ver,
            });
        }
        let base = self.effective();
        if new_min <= base.min_supported_ver {
            return Ok(None);
        }
        let next = SuperblockWireVersions {
            min_supported_ver: new_min,
            active_wire_ver: base.active_wire_ver,
        };
        if self.pending_superblock == Some(next) {
            return Ok(None);
        }
        self.pending_superblock = Some(next);
        Ok(Some(SuperblockUpgradeAction {
            previous: base,
            next,
        }))
    }

    /// Marks `persisted` as durable in the VSR superblock, updating
    /// [`Self::active_wire_ver`] and [`Self::min_supported_ver`].
    pub fn confirm_superblock_persisted(&mut self, persisted: SuperblockWireVersions) {
        if SuperblockWireVersions::new(persisted.min_supported_ver, persisted.active_wire_ver)
            .is_none()
            || persisted.min_supported_ver < self.persisted.min_supported_ver
            || persisted.active_wire_ver < self.persisted.active_wire_ver
            || persisted.active_wire_ver > self.local_max_supported
        {
            return;
        }
        self.persisted = persisted;
        if let Some(pending) = self.pending_superblock {
            if pending.active_wire_ver <= persisted.active_wire_ver
                && pending.min_supported_ver <= persisted.min_supported_ver
            {
                self.pending_superblock = None;
            } else {
                self.pending_superblock = Some(SuperblockWireVersions {
                    min_supported_ver: pending.min_supported_ver.max(persisted.min_supported_ver),
                    active_wire_ver: pending.active_wire_ver.max(persisted.active_wire_ver),
                });
            }
        }
    }

    /// Atomically persists `action.next` to both copies of `superblock` and
    /// confirms the transition in memory once durable.
    pub fn apply_to_superblock(
        &mut self,
        superblock: &mut Superblock,
        action: SuperblockUpgradeAction,
    ) -> Result<u64, LogError> {
        if SuperblockWireVersions::new(action.next.min_supported_ver, action.next.active_wire_ver)
            .is_none()
        {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "invalid superblock wire versions: min_supported_ver={}, active_wire_ver={}",
                    action.next.min_supported_ver, action.next.active_wire_ver
                ),
            )));
        }
        let current = superblock.wire_versions();
        let merged = SuperblockWireVersions {
            min_supported_ver: action
                .next
                .min_supported_ver
                .max(self.persisted.min_supported_ver)
                .max(current.min_supported_ver),
            active_wire_ver: action
                .next
                .active_wire_ver
                .max(self.persisted.active_wire_ver)
                .max(current.active_wire_ver),
        };
        let gen_written = if merged == current {
            superblock.generation()
        } else {
            superblock.write_wire_versions(merged)?
        };
        self.confirm_superblock_persisted(merged);
        Ok(gen_written)
    }

    /// Computes the highest wire version `<= self.local_max_supported`
    /// supported by every active replica in the group, if all active replicas
    /// have reported their capabilities.
    fn group_confirmed_target(&self) -> Option<u16> {
        if self.active_members.is_empty() {
            return None;
        }
        let mut min_max = self.local_max_supported;
        for &member in &self.active_members {
            let member_max = if member == self.local_node {
                self.local_max_supported
            } else {
                self.peer_caps.get(&member)?.max_supported_ver
            };
            min_max = min_max.min(member_max);
        }
        Some(min_max)
    }

    fn maybe_plan_phase2(&mut self) -> Option<SuperblockUpgradeAction> {
        let target = self.group_confirmed_target()?;
        let base = self.effective();
        if target <= base.active_wire_ver {
            return None;
        }
        let next = SuperblockWireVersions {
            min_supported_ver: base.min_supported_ver,
            active_wire_ver: target,
        };
        if self.pending_superblock == Some(next) {
            return None;
        }
        self.pending_superblock = Some(next);
        Some(SuperblockUpgradeAction {
            previous: base,
            next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_phase_upgrade_waits_for_all_active_members_then_bumps_superblock() {
        let initial = SuperblockWireVersions::new(2, 2).unwrap();

        // Replica 0 upgraded to N+1 = 3 while peers 1 and 2 are still on N = 2.
        let mut state = RollingUpgradeState::new(0, 3, initial, [0, 1, 2]).unwrap();
        assert_eq!(state.phase(), UpgradePhase::Phase1Mixed { target_ver: 3 });
        assert_eq!(state.emit_version(), 2);
        assert!(state.can_decode(2));
        assert!(state.can_decode(3));

        // Peer 1 still on v2, peer 2 upgraded to v3: still Phase 1!
        let peer1_v2 = PeerWireCaps::new(2, 2, 2).unwrap();
        let peer2_v3 = PeerWireCaps::new(2, 3, 2).unwrap();
        assert_eq!(state.record_peer_caps(1, peer1_v2), Ok(None));
        assert_eq!(state.record_peer_caps(2, peer2_v3), Ok(None));
        assert_eq!(state.phase(), UpgradePhase::Phase1Mixed { target_ver: 3 });
        assert_eq!(state.emit_version(), 2);
        assert_eq!(state.confirmed_count_for(3), 2);

        // Once peer 1 upgrades to v3, all 3 active members confirm v3 -> Phase 2!
        let peer1_v3 = PeerWireCaps::new(2, 3, 2).unwrap();
        let action = state
            .record_peer_caps(1, peer1_v3)
            .unwrap()
            .expect("phase 2 activation action");
        assert_eq!(action.previous, initial);
        assert_eq!(action.next, SuperblockWireVersions::new(2, 3).unwrap());
        assert_eq!(state.phase(), UpgradePhase::Phase2Ready { target_ver: 3 });
        // Still emits 2 until superblock persistence completes!
        assert_eq!(state.emit_version(), 2);

        // Confirm superblock persistence -> now emits 3 and reaches Steady.
        state.confirm_superblock_persisted(action.next);
        assert_eq!(state.emit_version(), 3);
        assert_eq!(state.phase(), UpgradePhase::Steady);
        assert_eq!(
            state.persisted(),
            SuperblockWireVersions::new(2, 3).unwrap()
        );

        // Advance min_supported_ver to 3 and verify refusal of old v2 peer.
        let min_action = state.advance_min_supported(3).unwrap().unwrap();
        state.confirm_superblock_persisted(min_action.next);
        assert_eq!(state.min_supported_ver(), 3);
        let refusal = state.record_peer_caps(1, peer1_v2).unwrap_err();
        assert_eq!(
            refusal,
            WireVersionRefusal::PeerTooOld {
                peer_max: 2,
                min_supported: 3,
            }
        );
        assert_eq!(refusal.refusal_code(), RefusalCode::Unsupported);
    }

    #[test]
    fn peer_wire_caps_encode_decode_round_trip() {
        let caps = PeerWireCaps::new(2, 3, 2).unwrap();
        let mut buf = Vec::new();
        caps.encode(&mut buf);
        assert_eq!(buf.len(), PEER_WIRE_CAPS_LEN);
        assert_eq!(PeerWireCaps::decode(&buf), Some(caps));
        assert!(PeerWireCaps::decode(&buf[..4]).is_none());
        assert!(PeerWireCaps::new(0, 2, 1).is_none());
        assert!(PeerWireCaps::new(3, 2, 2).is_none());
        assert!(PeerWireCaps::new(2, 3, 4).is_none());
    }

    #[test]
    fn concurrent_phase2_and_min_bump_join_monotonically_in_all_orders_and_refuse_downgrades() {
        let initial = SuperblockWireVersions::new(1, 2).unwrap();
        let target = SuperblockWireVersions::new(2, 3).unwrap();
        let peer_v3 = PeerWireCaps::new(1, 3, 2).unwrap();

        for phase2_first_request in [true, false] {
            let mut state = RollingUpgradeState::new(0, 3, initial, [0, 1, 2]).unwrap();
            let (a1, a2) = if phase2_first_request {
                assert_eq!(state.record_peer_caps(1, peer_v3), Ok(None));
                let p2 = state
                    .record_peer_caps(2, peer_v3)
                    .unwrap()
                    .expect("phase 2 action");
                assert_eq!(p2.previous, initial);
                assert_eq!(p2.next, SuperblockWireVersions::new(1, 3).unwrap());
                let min_a = state
                    .advance_min_supported(2)
                    .unwrap()
                    .expect("min bump action");
                assert_eq!(min_a.previous, SuperblockWireVersions::new(1, 3).unwrap());
                assert_eq!(min_a.next, target);
                (p2, min_a)
            } else {
                let min_a = state
                    .advance_min_supported(2)
                    .unwrap()
                    .expect("min bump action");
                assert_eq!(min_a.previous, initial);
                assert_eq!(min_a.next, SuperblockWireVersions::new(2, 2).unwrap());
                assert_eq!(state.record_peer_caps(1, peer_v3), Ok(None));
                let p2 = state
                    .record_peer_caps(2, peer_v3)
                    .unwrap()
                    .expect("phase 2 action");
                assert_eq!(p2.previous, SuperblockWireVersions::new(2, 2).unwrap());
                assert_eq!(p2.next, target);
                (min_a, p2)
            };

            // Confirming the earlier action first preserves the higher pending component.
            let mut s_forward = state.clone();
            s_forward.confirm_superblock_persisted(a1.next);
            assert_eq!(s_forward.persisted(), a1.next);
            assert_eq!(s_forward.pending_superblock(), Some(target));
            s_forward.confirm_superblock_persisted(a2.next);
            assert_eq!(s_forward.persisted(), target);
            assert_eq!(s_forward.pending_superblock(), None);

            // Confirming the joined action first ignores the stale earlier confirmation.
            let mut s_reverse = state.clone();
            s_reverse.confirm_superblock_persisted(a2.next);
            assert_eq!(s_reverse.persisted(), target);
            assert_eq!(s_reverse.pending_superblock(), None);
            s_reverse.confirm_superblock_persisted(a1.next);
            assert_eq!(s_reverse.persisted(), target);

            // Out-of-range and lowering confirmations leave `persisted` unchanged.
            s_reverse.confirm_superblock_persisted(SuperblockWireVersions::new(1, 3).unwrap());
            assert_eq!(s_reverse.persisted(), target);
            s_reverse.confirm_superblock_persisted(SuperblockWireVersions::new(2, 2).unwrap());
            assert_eq!(s_reverse.persisted(), target);
            s_reverse.confirm_superblock_persisted(SuperblockWireVersions::new(2, 4).unwrap());
            assert_eq!(s_reverse.persisted(), target);
        }

        // Confirming an unrelated component-wise partial advance merges pending bounds.
        let mut s_partial = RollingUpgradeState::new(0, 3, initial, [0, 1, 2]).unwrap();
        assert_eq!(s_partial.record_peer_caps(1, peer_v3), Ok(None));
        let _ = s_partial.record_peer_caps(2, peer_v3).unwrap().unwrap();
        let _ = s_partial.advance_min_supported(2).unwrap().unwrap();
        s_partial.confirm_superblock_persisted(SuperblockWireVersions::new(2, 2).unwrap());
        assert_eq!(
            s_partial.persisted(),
            SuperblockWireVersions::new(2, 2).unwrap()
        );
        assert_eq!(s_partial.pending_superblock(), Some(target));
        s_partial.confirm_superblock_persisted(SuperblockWireVersions::new(1, 3).unwrap());
        assert_eq!(
            s_partial.persisted(),
            SuperblockWireVersions::new(2, 2).unwrap()
        );
        assert_eq!(s_partial.pending_superblock(), Some(target));
    }
}
