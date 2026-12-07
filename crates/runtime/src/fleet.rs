//! Persistent two-copy fleet block, placement table hint persistence, and
//! startup table seeding for a partitioned fleet.
//!
//! A node's data directory holds two root-level metadata artifacts:
//!
//! 1. **The fleet block** ([`FLEET_BLOCK_NAME`] and [`FLEET_BLOCK_TWIN_NAME`]):
//!    a checksummed binary record written only by explicit format/enroll
//!    operations and kept as a two-copy atomic pair following the superblock
//!    pair rule (temporary file write, file sync, atomic rename, directory sync
//!    for the older/damaged copy first, then the other copy). It stores the
//!    fleet's `cluster_id`, this node's `node_id`, fixed partition count,
//!    [`RoutingSeed`], [`PartitionRule`], format timestamp, and formation
//!    placement for every partition `0..partitions`.
//! 2. **The placement hint file** ([`FLEET_HINTS_NAME`]): a single-copy
//!    checksummed snapshot of a [`Table`] atomically replaced via temporary
//!    file + sync + rename + directory sync. A missing or damaged hint file is
//!    ignored at startup and counted in [`FleetHintStats`].
//!
//! Neither file decides which partitions a node runs (only each partition's
//! own superblock pair decides that). At startup, [`seed_placement_table`]
//! seeds the placement [`Table`] in strict rank order: own partition records
//! above the hint file above the fleet block's formation placement, without
//! ever downgrading a higher `(count, epoch, view)` entry.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::placement::{
    Address, Entry, MAX_ADDRESS, MAX_ENTRY, MAX_MEMBERS, Member, NodeEntry, NodeId, PlacementError,
    Source, Table, USE_ADMIN, USE_CLIENT, USE_PEER, ring,
};
use zr_core::{PartitionRule, RoutingSeed};
use zr_io::{Dir, File};

/// Primary copy filename of the fleet block at the root of a node's data directory.
pub const FLEET_BLOCK_NAME: &str = "fleet.block";

/// Twin copy filename of the fleet block at the root of a node's data directory.
pub const FLEET_BLOCK_TWIN_NAME: &str = "fleet.block.1";

/// Temporary filename used for atomic replacement of either fleet block copy.
const FLEET_BLOCK_TEMP_NAME: &str = "fleet.block.tmp";

/// Filename of the persisted placement table hint snapshot at the data directory root.
pub const FLEET_HINTS_NAME: &str = "fleet.hints";

/// Temporary filename used for atomic replacement of the hint snapshot.
const FLEET_HINTS_TEMP_NAME: &str = "fleet.hints.tmp";

/// 8-byte magic header for the binary fleet block format.
pub const FLEET_BLOCK_MAGIC: [u8; 8] = *b"ZRFLTB01";

/// Current binary format version of the fleet block.
pub const FLEET_BLOCK_VERSION: u32 = 1;

/// 8-byte magic header for the binary placement hint file format.
pub const FLEET_HINTS_MAGIC: [u8; 8] = *b"ZRFHNT01";

/// Current binary format version of the placement hint file.
pub const FLEET_HINTS_VERSION: u32 = 1;

/// Maximum accepted byte length of a fleet block file (64 MiB).
pub const MAX_FLEET_BLOCK_BYTES: usize = 64 * 1024 * 1024;

/// Maximum accepted byte length of a placement hint file (64 MiB).
pub const MAX_FLEET_HINTS_BYTES: usize = 64 * 1024 * 1024;

/// Maximum partition count accepted inside a fleet block or hint file (1,048,576).
pub const MAX_FLEET_PARTITIONS: u32 = 1 << 20;

/// Maximum formation members allowed per partition (matches [`MAX_MEMBERS`]).
pub const MAX_FORMATION_MEMBERS: usize = MAX_MEMBERS;

/// Maximum UTF-8 byte length of any single member address (matches [`MAX_ADDRESS`]).
pub const MAX_ADDR_BYTES: usize = MAX_ADDRESS;

/// Maximum node entries accepted in a placement hint file (all valid node IDs `0..=65_534`).
pub const MAX_HINT_NODES: usize = u16::MAX as usize;

/// Fixed header length before the variable partition rule bytes in a fleet block:
/// magic(8) + version(4) + crc(4) + generation(8) + cluster_id(8) + node_id(2) +
/// reserved(2) + partitions(4) + routing_seed(16) + formatted_at_ms(8) + rule_len(1).
const FLEET_HEADER_PREFIX_LEN: usize = 8 + 4 + 4 + 8 + 8 + 2 + 2 + 4 + 16 + 8 + 1;

/// Minimum legal byte length of a fleet block (header prefix + 1-byte WholeKey rule + 4-byte body_len).
const MIN_FLEET_BLOCK_BYTES: usize = FLEET_HEADER_PREFIX_LEN + 1 + 4;

/// Minimum encoded bytes for a single partition in the formation payload:
/// member_count(1) + 1 member (node_id(2) + peer_len(2) + 1 byte + client_len(2) + admin_len(2)).
const MIN_PARTITION_RECORD_BYTES: u64 = 1 + 2 + 2 + 1 + 2 + 2;

/// Minimum encoded bytes for a single member in the formation payload.
const MIN_MEMBER_RECORD_BYTES: u64 = 2 + 2 + 1 + 2 + 2;

/// Fixed header length of the placement hint file:
/// magic(8) + version(4) + crc(4) + cluster_id(8) + partitions(4) + entry_count(4) + node_count(4).
const HINTS_HEADER_LEN: usize = 8 + 4 + 4 + 8 + 4 + 4 + 4;

/// Minimum encoded bytes per entry or node entry in a hint file (`u16` len + at least 1 byte).
const MIN_HINT_ITEM_BYTES: u64 = 3;

/// One member in a partition's formation placement list.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FleetMember {
    /// Node number in the fleet (`0..=65_534`; `u16::MAX` is never a node).
    pub node_id: NodeId,
    /// Peer-link address (`USE_PEER`), required (`1..=MAX_ADDR_BYTES` UTF-8 bytes).
    pub peer_addr: String,
    /// Optional client-facing address (`USE_CLIENT`, `1..=MAX_ADDR_BYTES` UTF-8 bytes when set).
    pub client_addr: Option<String>,
    /// Optional administration listener address (`USE_ADMIN`, `1..=MAX_ADDR_BYTES` UTF-8 bytes when set).
    pub admin_addr: Option<String>,
}

impl FleetMember {
    /// Constructs and validates a formation member.
    pub fn new(
        node_id: NodeId,
        peer_addr: impl Into<String>,
        client_addr: Option<String>,
        admin_addr: Option<String>,
    ) -> Result<FleetMember, FleetError> {
        let member = FleetMember {
            node_id,
            peer_addr: peer_addr.into(),
            client_addr,
            admin_addr,
        };
        member.validate()?;
        Ok(member)
    }

    /// Validates node ID and address length bounds.
    pub fn validate(&self) -> Result<(), FleetError> {
        if self.node_id == u16::MAX {
            return Err(FleetError::Invalid("node_id 65535 is reserved"));
        }
        if self.peer_addr.is_empty() || self.peer_addr.len() > MAX_ADDR_BYTES {
            return Err(FleetError::Invalid("peer_addr must be 1..=128 UTF-8 bytes"));
        }
        if let Some(ref addr) = self.client_addr
            && (addr.is_empty() || addr.len() > MAX_ADDR_BYTES)
        {
            return Err(FleetError::Invalid(
                "client_addr must be 1..=128 UTF-8 bytes when present",
            ));
        }
        if let Some(ref addr) = self.admin_addr
            && (addr.is_empty() || addr.len() > MAX_ADDR_BYTES)
        {
            return Err(FleetError::Invalid(
                "admin_addr must be 1..=128 UTF-8 bytes when present",
            ));
        }
        Ok(())
    }

    /// Converts this formation member into a [`Member`] with formation stint `0`.
    pub fn to_placement_member(&self) -> Result<Member, PlacementError> {
        let mut addrs = Vec::with_capacity(3);
        addrs.push(Address::new(USE_PEER, &self.peer_addr)?);
        if let Some(ref client) = self.client_addr {
            addrs.push(Address::new(USE_CLIENT, client)?);
        }
        if let Some(ref admin) = self.admin_addr {
            addrs.push(Address::new(USE_ADMIN, admin)?);
        }
        Member::new(self.node_id, 0, addrs)
    }
}

/// Persistent fleet identity, routing parameters, and formation placement stored
/// at the root of a node's data directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetBlock {
    /// Explicit monotonic generation (`>= 1` once persisted).
    pub generation: u64,
    /// Unique fleet identifier drawn at format.
    pub cluster_id: u64,
    /// This node's unique number within the fleet (`0..=65_534`).
    pub node_id: NodeId,
    /// Fixed number of partitions in the fleet (`1..=MAX_FLEET_PARTITIONS`).
    pub partitions: u32,
    /// Fleet routing seed (16-byte secret; [`fmt::Debug`] prints only its fingerprint).
    pub routing_seed: RoutingSeed,
    /// Canonical partition placement-key extraction rule.
    pub partition_rule: PartitionRule,
    /// Format timestamp in milliseconds since the Unix epoch.
    pub formatted_at_ms: u64,
    /// Ordered formation member list for each partition `0..partitions`.
    pub formation: Vec<Vec<FleetMember>>,
}

impl FleetBlock {
    /// Builds a formation placement table over `nodes` using the canonical
    /// [`ring`] placement for `partitions` partitions and `replicas` replicas each.
    pub fn formation_from_ring(
        nodes: &[FleetMember],
        partitions: u32,
        replicas: usize,
    ) -> Result<Vec<Vec<FleetMember>>, FleetError> {
        if partitions == 0 || partitions > MAX_FLEET_PARTITIONS {
            return Err(FleetError::Invalid(
                "partitions must be in 1..=MAX_FLEET_PARTITIONS",
            ));
        }
        let mut by_id = BTreeMap::new();
        let mut ids = Vec::with_capacity(nodes.len());
        for m in nodes {
            m.validate()?;
            if by_id.insert(m.node_id, m.clone()).is_some() {
                return Err(FleetError::Invalid("duplicate node_id in fleet node list"));
            }
            ids.push(m.node_id);
        }
        let lists = ring(&ids, partitions, replicas)?;
        let mut out = Vec::with_capacity(lists.len());
        for list in lists {
            let mut members = Vec::with_capacity(list.len());
            for id in list {
                let member = by_id
                    .get(&id)
                    .cloned()
                    .ok_or(FleetError::Invalid("ring returned unknown node_id"))?;
                members.push(member);
            }
            out.push(members);
        }
        Ok(out)
    }

    /// Validates all structural invariants of this fleet block before persistence.
    pub fn validate(&self) -> Result<(), FleetError> {
        if self.generation == 0 {
            return Err(FleetError::Invalid("generation must be at least 1"));
        }
        if self.node_id == u16::MAX {
            return Err(FleetError::Invalid("node_id 65535 is reserved"));
        }
        if self.partitions == 0 || self.partitions > MAX_FLEET_PARTITIONS {
            return Err(FleetError::Invalid(
                "partitions must be in 1..=MAX_FLEET_PARTITIONS",
            ));
        }
        self.partition_rule
            .validate()
            .map_err(|_| FleetError::Invalid("partition_rule fields outside 1..=4"))?;
        if self.formation.len() != self.partitions as usize {
            return Err(FleetError::Invalid(
                "formation length must equal partitions",
            ));
        }
        for members in &self.formation {
            if members.is_empty() || members.len() > MAX_FORMATION_MEMBERS {
                return Err(FleetError::Invalid(
                    "each partition must have 1..=15 formation members",
                ));
            }
            for (i, m) in members.iter().enumerate() {
                m.validate()?;
                if members[..i].iter().any(|prev| prev.node_id == m.node_id) {
                    return Err(FleetError::Invalid(
                        "duplicate node_id in a partition formation list",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates node startup configuration against the persisted fleet block,
    /// returning [`FleetError::ConfigMismatch`] naming both expected and stored
    /// values on any disagreement.
    pub fn validate_config(
        &self,
        expected_node: NodeId,
        expected_cluster: Option<u64>,
        expected_partitions: Option<u32>,
    ) -> Result<(), FleetError> {
        if expected_node != self.node_id {
            return Err(FleetError::ConfigMismatch {
                field: "node_id",
                expected: expected_node.to_string(),
                stored: self.node_id.to_string(),
            });
        }
        if let Some(cluster) = expected_cluster
            && cluster != self.cluster_id
        {
            return Err(FleetError::ConfigMismatch {
                field: "cluster_id",
                expected: cluster.to_string(),
                stored: self.cluster_id.to_string(),
            });
        }
        if let Some(parts) = expected_partitions
            && parts != self.partitions
        {
            return Err(FleetError::ConfigMismatch {
                field: "partitions",
                expected: parts.to_string(),
                stored: self.partitions.to_string(),
            });
        }
        Ok(())
    }

    /// Validates optional expected routing parameters against the persisted fleet block.
    ///
    /// On routing seed mismatch, only the 64-bit seed fingerprints are reported —
    /// raw secret seed bytes are never exposed.
    pub fn validate_routing(
        &self,
        expected_seed: Option<RoutingSeed>,
        expected_rule: Option<PartitionRule>,
    ) -> Result<(), FleetError> {
        if let Some(seed) = expected_seed
            && seed != self.routing_seed
        {
            return Err(FleetError::ConfigMismatch {
                field: "routing_seed",
                expected: format!("fingerprint:{:016x}", seed.fingerprint()),
                stored: format!("fingerprint:{:016x}", self.routing_seed.fingerprint()),
            });
        }
        if let Some(rule) = expected_rule
            && rule != self.partition_rule
        {
            return Err(FleetError::ConfigMismatch {
                field: "partition_rule",
                expected: rule.to_string(),
                stored: self.partition_rule.to_string(),
            });
        }
        Ok(())
    }

    /// Returns the ordered formation member list for `partition`, if in range.
    pub fn formation_members(&self, partition: u32) -> Option<&[FleetMember]> {
        self.formation.get(partition as usize).map(Vec::as_slice)
    }

    /// Returns `true` when `node_id` is listed in `partition`'s formation placement.
    ///
    /// Used at startup when a partition's local superblock pair is lost while
    /// the fleet block remains intact to decide whether the node may start a
    /// healing formation replica.
    pub fn is_formation_member(&self, partition: u32, node_id: NodeId) -> bool {
        self.formation_members(partition)
            .is_some_and(|members| members.iter().any(|m| m.node_id == node_id))
    }

    /// Builds the lowest-rank formation [`Entry`] (`count = 0`, `epoch = 0`,
    /// `view = None`, `leader = None`, stint `0`) for `partition`.
    pub fn formation_entry(&self, partition: u32) -> Result<Entry, FleetError> {
        let members_raw = self
            .formation_members(partition)
            .ok_or(FleetError::Invalid("partition out of range of fleet block"))?;
        let mut members = Vec::with_capacity(members_raw.len());
        for m in members_raw {
            members.push(m.to_placement_member()?);
        }
        Ok(Entry::new(partition, 0, 0, None, None, members)?)
    }

    /// Encodes this fleet block into its canonical checksummed binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, FleetError> {
        self.validate()?;
        let (rule_buf, rule_len) = self
            .partition_rule
            .to_wire_bytes()
            .map_err(|_| FleetError::Invalid("invalid partition_rule"))?;

        let mut body = Vec::new();
        for members in &self.formation {
            body.push(members.len() as u8);
            for m in members {
                body.extend_from_slice(&m.node_id.to_le_bytes());
                put_str(&mut body, &m.peer_addr);
                put_opt_str(&mut body, m.client_addr.as_deref());
                put_opt_str(&mut body, m.admin_addr.as_deref());
            }
        }
        let body_len = u32::try_from(body.len())
            .map_err(|_| FleetError::Invalid("fleet block body exceeds u32 length"))?;
        let total_len = FLEET_HEADER_PREFIX_LEN
            .checked_add(rule_len)
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(body.len()))
            .ok_or(FleetError::Invalid("fleet block length overflow"))?;
        if total_len > MAX_FLEET_BLOCK_BYTES {
            return Err(FleetError::Invalid(
                "fleet block exceeds MAX_FLEET_BLOCK_BYTES",
            ));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&FLEET_BLOCK_MAGIC);
        out.extend_from_slice(&FLEET_BLOCK_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder at 12..16
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.extend_from_slice(&self.node_id.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved
        out.extend_from_slice(&self.partitions.to_le_bytes());
        out.extend_from_slice(&self.routing_seed.to_bytes());
        out.extend_from_slice(&self.formatted_at_ms.to_le_bytes());
        out.push(rule_len as u8);
        out.extend_from_slice(&rule_buf[..rule_len]);
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&body);

        let crc = crc32c_append(crc32c(&out[..12]), &out[16..]);
        out[12..16].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and validates a fleet block from its binary representation.
    pub fn decode(bytes: &[u8]) -> Result<FleetBlock, FleetError> {
        match decode_fleet_copy(bytes) {
            CopyParse::Intact(block) => Ok(block),
            CopyParse::UnsupportedVersion(version) => Err(FleetError::UnsupportedVersion {
                file: FLEET_BLOCK_NAME.to_owned(),
                version,
            }),
            CopyParse::Corrupt(detail) => Err(FleetError::Corrupt {
                file: FLEET_BLOCK_NAME.to_owned(),
                detail,
            }),
        }
    }
}

/// Which repair action [`open_fleet_block`] performed before returning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FleetRepair {
    /// Copy 0 (`fleet.block`) was missing or damaged and was rewritten from copy 1.
    RepairedCopy0,
    /// Copy 1 (`fleet.block.1`) was missing or damaged and was rewritten from copy 0.
    RepairedCopy1,
    /// Copy 0 held an older generation and was rewritten from copy 1.
    SyncedLaggingCopy0 {
        /// Generation found on copy 0 before repair.
        from_generation: u64,
        /// Generation copied from copy 1.
        to_generation: u64,
    },
    /// Copy 1 held an older generation and was rewritten from copy 0.
    SyncedLaggingCopy1 {
        /// Generation found on copy 1 before repair.
        from_generation: u64,
        /// Generation copied from copy 0.
        to_generation: u64,
    },
}

/// Outcome of opening a node's data directory for its fleet block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FleetOpen {
    /// Neither copy exists; the node has not been formatted or enrolled yet.
    Unformatted,
    /// At least one valid copy existed (and any damaged or lagging twin has been
    /// rewritten and synced to match).
    Formatted {
        /// Verified fleet block at the highest intact generation.
        block: FleetBlock,
        /// Repair performed during open, if either copy was missing, damaged, or stale.
        repair: Option<FleetRepair>,
    },
}

/// Errors produced by fleet block persistence, validation, hint encoding, or seeding.
#[derive(Debug)]
#[non_exhaustive]
pub enum FleetError {
    /// An underlying directory or file I/O operation failed (never retried).
    Io {
        /// Operation that failed (for example `"write"`, `"sync"`, `"rename"`, `"dir_sync"`).
        op: &'static str,
        /// Filename involved in the failed operation.
        file: String,
        /// Underlying OS or simulated disk error.
        source: io::Error,
    },
    /// On-disk fleet block bytes are truncated, damaged, or failed checksum/invariant checks.
    Corrupt {
        /// Name of the corrupt file(s).
        file: String,
        /// Description of the detected damage.
        detail: String,
    },
    /// A checksum-valid fleet block copy was written by a newer format version.
    UnsupportedVersion {
        /// Name of the file carrying the newer version.
        file: String,
        /// Unsupported format version number.
        version: u32,
    },
    /// Node startup configuration disagreed with the persisted fleet block.
    ConfigMismatch {
        /// Name of the disagreeing field (`"node_id"`, `"cluster_id"`, `"partitions"`, etc.).
        field: &'static str,
        /// Expected value from caller configuration.
        expected: String,
        /// Stored value found in the fleet block (or hint table).
        stored: String,
    },
    /// [`format_fleet_block`] was called on a directory that already holds a fleet block copy.
    AlreadyFormatted {
        /// Existing fleet block filename that prevented reformatting.
        file: &'static str,
    },
    /// [`write_fleet_block`] attempted to write a generation not strictly above the stored one.
    NonMonotonicGeneration {
        /// Highest intact generation currently persisted on disk.
        current: u64,
        /// Generation the caller attempted to write.
        attempted: u64,
    },
    /// Caller supplied an invalid fleet block or argument.
    Invalid(&'static str),
    /// Placement table or entry construction/validation failed.
    Placement(PlacementError),
}

impl From<PlacementError> for FleetError {
    fn from(err: PlacementError) -> FleetError {
        FleetError::Placement(err)
    }
}

impl fmt::Display for FleetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FleetError::Io { op, file, source } => {
                write!(f, "fleet I/O error during {op} of {file}: {source}")
            }
            FleetError::Corrupt { file, detail } => {
                write!(f, "corrupt fleet file {file}: {detail}")
            }
            FleetError::UnsupportedVersion { file, version } => {
                write!(
                    f,
                    "fleet file {file} uses unsupported format version {version}"
                )
            }
            FleetError::ConfigMismatch {
                field,
                expected,
                stored,
            } => write!(
                f,
                "fleet config mismatch for {field}: expected {expected}, stored {stored}"
            ),
            FleetError::AlreadyFormatted { file } => {
                write!(f, "data directory is already formatted ({file} exists)")
            }
            FleetError::NonMonotonicGeneration { current, attempted } => write!(
                f,
                "fleet block generation {attempted} does not advance past stored generation {current}"
            ),
            FleetError::Invalid(why) => write!(f, "invalid fleet block: {why}"),
            FleetError::Placement(err) => write!(f, "fleet placement error: {err}"),
        }
    }
}

impl std::error::Error for FleetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FleetError::Io { source, .. } => Some(source),
            FleetError::Placement(err) => Some(err),
            _ => None,
        }
    }
}

/// Atomic counters tracking placement hint files ignored during startup.
#[derive(Debug, Default)]
pub struct FleetHintStats {
    ignored_corrupt: AtomicU64,
    ignored_mismatch: AtomicU64,
    ignored_io: AtomicU64,
}

impl FleetHintStats {
    /// Creates zeroed hint-load counters.
    pub fn new() -> FleetHintStats {
        FleetHintStats::default()
    }

    /// Hint files ignored due to corruption, truncation, bad checksum, or unknown version.
    pub fn ignored_corrupt(&self) -> u64 {
        self.ignored_corrupt.load(Ordering::Relaxed)
    }

    /// Hint files ignored because their `cluster_id` or `partitions` disagreed with the fleet block.
    pub fn ignored_mismatch(&self) -> u64 {
        self.ignored_mismatch.load(Ordering::Relaxed)
    }

    /// Hint files ignored because reading the file returned an I/O error.
    pub fn ignored_io(&self) -> u64 {
        self.ignored_io.load(Ordering::Relaxed)
    }

    /// Total ignored hint loads across all warning categories.
    pub fn ignored_total(&self) -> u64 {
        self.ignored_corrupt()
            .saturating_add(self.ignored_mismatch())
            .saturating_add(self.ignored_io())
    }
}

// ---------------------------------------------------------------------------
// Two-copy fleet block persistence (format, write, open/repair)
// ---------------------------------------------------------------------------

/// Formats an unformatted node data directory by writing both copies of `block`
/// (`fleet.block`, then `fleet.block.1`) atomically with full syncs.
///
/// Refuses with [`FleetError::AlreadyFormatted`] if either copy already exists
/// (even if damaged), and never retries any failed write, sync, rename, or
/// directory sync.
pub fn format_fleet_block(dir: &dyn Dir, block: &FleetBlock) -> Result<(), FleetError> {
    block.validate()?;
    for name in [FLEET_BLOCK_NAME, FLEET_BLOCK_TWIN_NAME] {
        if dir.exists(name).map_err(|e| io_err("exists", name, e))? {
            return Err(FleetError::AlreadyFormatted { file: name });
        }
    }
    let bytes = block.encode()?;
    write_copy_atomic(dir, FLEET_BLOCK_NAME, FLEET_BLOCK_TEMP_NAME, &bytes)?;
    write_copy_atomic(dir, FLEET_BLOCK_TWIN_NAME, FLEET_BLOCK_TEMP_NAME, &bytes)?;
    Ok(())
}

/// Persists `block` across both fleet block copies (`fleet.block` and
/// `fleet.block.1`), enforcing strictly monotonic generation above any intact
/// copy already on disk.
///
/// Writes the older or damaged copy first (temp write, file sync, rename,
/// directory sync) and only then updates the newer intact copy, so a crash or
/// fault at any step preserves at least one durable valid copy. Never retries
/// any failed I/O operation.
pub fn write_fleet_block(dir: &dyn Dir, block: &FleetBlock) -> Result<(), FleetError> {
    block.validate()?;
    let c0 = read_copy(dir, FLEET_BLOCK_NAME)?;
    let c1 = read_copy(dir, FLEET_BLOCK_TWIN_NAME)?;
    for (name, state) in [(FLEET_BLOCK_NAME, &c0), (FLEET_BLOCK_TWIN_NAME, &c1)] {
        if let CopyState::UnsupportedVersion(version) = *state {
            return Err(FleetError::UnsupportedVersion {
                file: name.to_owned(),
                version,
            });
        }
    }
    match (&c0, &c1) {
        (CopyState::Corrupt(d0), CopyState::Corrupt(d1)) => {
            return Err(FleetError::Corrupt {
                file: format!("{FLEET_BLOCK_NAME}, {FLEET_BLOCK_TWIN_NAME}"),
                detail: format!("{FLEET_BLOCK_NAME}: {d0}; {FLEET_BLOCK_TWIN_NAME}: {d1}"),
            });
        }
        (CopyState::Corrupt(d0), CopyState::Missing) => {
            return Err(FleetError::Corrupt {
                file: FLEET_BLOCK_NAME.to_owned(),
                detail: format!("{d0} (twin {FLEET_BLOCK_TWIN_NAME} is missing)"),
            });
        }
        (CopyState::Missing, CopyState::Corrupt(d1)) => {
            return Err(FleetError::Corrupt {
                file: FLEET_BLOCK_TWIN_NAME.to_owned(),
                detail: format!("{d1} (primary {FLEET_BLOCK_NAME} is missing)"),
            });
        }
        (
            CopyState::Intact {
                block: b0,
                bytes: raw0,
            },
            CopyState::Intact {
                block: b1,
                bytes: raw1,
            },
        ) if b0.generation == b1.generation && raw0 != raw1 => {
            return Err(FleetError::Corrupt {
                file: format!("{FLEET_BLOCK_NAME}, {FLEET_BLOCK_TWIN_NAME}"),
                detail: format!(
                    "both copies hold generation {} with differing payloads",
                    b0.generation
                ),
            });
        }
        _ => {}
    }

    let g0 = c0.generation();
    let g1 = c1.generation();
    let highest = g0.unwrap_or(0).max(g1.unwrap_or(0));
    if highest > 0 && block.generation <= highest {
        return Err(FleetError::NonMonotonicGeneration {
            current: highest,
            attempted: block.generation,
        });
    }

    let bytes = block.encode()?;
    // Overwrite the older or missing/corrupt copy first so the newest intact copy
    // remains untouched until the replacement copy is completely durable.
    let copy1_first = match (g0, g1) {
        (Some(_), None) => true,
        (Some(a), Some(b)) if a > b => true,
        _ => false,
    };
    let order = if copy1_first {
        [FLEET_BLOCK_TWIN_NAME, FLEET_BLOCK_NAME]
    } else {
        [FLEET_BLOCK_NAME, FLEET_BLOCK_TWIN_NAME]
    };
    write_copy_atomic(dir, order[0], FLEET_BLOCK_TEMP_NAME, &bytes)?;
    write_copy_atomic(dir, order[1], FLEET_BLOCK_TEMP_NAME, &bytes)?;
    Ok(())
}

/// Opens the fleet block pair in `dir` following the two-copy superblock rule:
///
/// - Neither copy exists: returns [`FleetOpen::Unformatted`] without creating
///   or modifying any file.
/// - Either copy carries a checksum-valid newer format version: returns
///   [`FleetError::UnsupportedVersion`] without modifying any file.
/// - Neither copy is intact (both corrupt, or one missing and one corrupt):
///   returns [`FleetError::Corrupt`] naming the file(s).
/// - Both copies share the highest generation with conflicting bytes: returns
///   [`FleetError::Corrupt`].
/// - Exactly one copy is intact, or one copy lags in generation: atomically
///   rewrites and syncs the missing/damaged/lagging copy from the intact
///   higher-generation copy before returning [`FleetOpen::Formatted`].
///
/// Never retries any failed write, sync, rename, or directory sync.
pub fn open_fleet_block(dir: &dyn Dir) -> Result<FleetOpen, FleetError> {
    let c0 = read_copy(dir, FLEET_BLOCK_NAME)?;
    let c1 = read_copy(dir, FLEET_BLOCK_TWIN_NAME)?;

    if let CopyState::UnsupportedVersion(version) = c0 {
        return Err(FleetError::UnsupportedVersion {
            file: FLEET_BLOCK_NAME.to_owned(),
            version,
        });
    }
    if let CopyState::UnsupportedVersion(version) = c1 {
        return Err(FleetError::UnsupportedVersion {
            file: FLEET_BLOCK_TWIN_NAME.to_owned(),
            version,
        });
    }

    match (c0, c1) {
        (CopyState::Missing, CopyState::Missing) => Ok(FleetOpen::Unformatted),
        (CopyState::Corrupt(d0), CopyState::Corrupt(d1)) => Err(FleetError::Corrupt {
            file: format!("{FLEET_BLOCK_NAME}, {FLEET_BLOCK_TWIN_NAME}"),
            detail: format!("{FLEET_BLOCK_NAME}: {d0}; {FLEET_BLOCK_TWIN_NAME}: {d1}"),
        }),
        (CopyState::Corrupt(d0), CopyState::Missing) => Err(FleetError::Corrupt {
            file: FLEET_BLOCK_NAME.to_owned(),
            detail: format!("{d0} (twin {FLEET_BLOCK_TWIN_NAME} is missing)"),
        }),
        (CopyState::Missing, CopyState::Corrupt(d1)) => Err(FleetError::Corrupt {
            file: FLEET_BLOCK_TWIN_NAME.to_owned(),
            detail: format!("{d1} (primary {FLEET_BLOCK_NAME} is missing)"),
        }),
        (
            CopyState::Intact {
                block: b0,
                bytes: raw0,
            },
            CopyState::Missing | CopyState::Corrupt(_),
        ) => {
            write_copy_atomic(dir, FLEET_BLOCK_TWIN_NAME, FLEET_BLOCK_TEMP_NAME, &raw0)?;
            Ok(FleetOpen::Formatted {
                block: b0,
                repair: Some(FleetRepair::RepairedCopy1),
            })
        }
        (
            CopyState::Missing | CopyState::Corrupt(_),
            CopyState::Intact {
                block: b1,
                bytes: raw1,
            },
        ) => {
            write_copy_atomic(dir, FLEET_BLOCK_NAME, FLEET_BLOCK_TEMP_NAME, &raw1)?;
            Ok(FleetOpen::Formatted {
                block: b1,
                repair: Some(FleetRepair::RepairedCopy0),
            })
        }
        (
            CopyState::Intact {
                block: b0,
                bytes: raw0,
            },
            CopyState::Intact {
                block: b1,
                bytes: raw1,
            },
        ) => {
            if b0.generation > b1.generation {
                let to_generation = b0.generation;
                write_copy_atomic(dir, FLEET_BLOCK_TWIN_NAME, FLEET_BLOCK_TEMP_NAME, &raw0)?;
                Ok(FleetOpen::Formatted {
                    block: b0,
                    repair: Some(FleetRepair::SyncedLaggingCopy1 {
                        from_generation: b1.generation,
                        to_generation,
                    }),
                })
            } else if b1.generation > b0.generation {
                let to_generation = b1.generation;
                write_copy_atomic(dir, FLEET_BLOCK_NAME, FLEET_BLOCK_TEMP_NAME, &raw1)?;
                Ok(FleetOpen::Formatted {
                    block: b1,
                    repair: Some(FleetRepair::SyncedLaggingCopy0 {
                        from_generation: b0.generation,
                        to_generation,
                    }),
                })
            } else if raw0 != raw1 {
                Err(FleetError::Corrupt {
                    file: format!("{FLEET_BLOCK_NAME}, {FLEET_BLOCK_TWIN_NAME}"),
                    detail: format!(
                        "both copies hold generation {} with differing payloads",
                        b0.generation
                    ),
                })
            } else {
                Ok(FleetOpen::Formatted {
                    block: b0,
                    repair: None,
                })
            }
        }
        (CopyState::UnsupportedVersion(_), _) | (_, CopyState::UnsupportedVersion(_)) => {
            // Checked above before matching.
            Err(FleetError::Invalid("unexpected unsupported version state"))
        }
    }
}

// ---------------------------------------------------------------------------
// Placement table hint persistence (`fleet.hints`)
// ---------------------------------------------------------------------------

/// Encodes `table` for `cluster_id` into the checksummed binary hint format
/// (`magic = ZRFHNT01`, `version = 1`, CRC-32C).
pub fn encode_fleet_hints(cluster_id: u64, table: &Table) -> Result<Vec<u8>, FleetError> {
    let partitions = table.partitions();
    if partitions == 0 || partitions > MAX_FLEET_PARTITIONS {
        return Err(FleetError::Invalid(
            "hint table partitions outside 1..=MAX_FLEET_PARTITIONS",
        ));
    }
    let mut entries = Vec::new();
    for p in 0..partitions {
        if let Some(slot) = table.get(p) {
            entries.push(slot.entry().bytes());
        }
    }
    let mut nodes = Vec::new();
    for slot in table.nodes() {
        nodes.push(slot.entry().bytes());
    }
    if nodes.len() > MAX_HINT_NODES {
        return Err(FleetError::Invalid(
            "hint node count exceeds MAX_HINT_NODES",
        ));
    }

    let mut total_len = HINTS_HEADER_LEN;
    for b in entries.iter().chain(&nodes) {
        if b.is_empty() || b.len() > MAX_ENTRY {
            return Err(FleetError::Invalid(
                "hint entry length outside 1..=MAX_ENTRY",
            ));
        }
        total_len = total_len
            .checked_add(2)
            .and_then(|n| n.checked_add(b.len()))
            .ok_or(FleetError::Invalid("hint file length overflow"))?;
    }
    if total_len > MAX_FLEET_HINTS_BYTES {
        return Err(FleetError::Invalid(
            "hint snapshot exceeds MAX_FLEET_HINTS_BYTES",
        ));
    }

    let entry_count = u32::try_from(entries.len())
        .map_err(|_| FleetError::Invalid("hint entry count exceeds u32"))?;
    let node_count = u32::try_from(nodes.len())
        .map_err(|_| FleetError::Invalid("hint node count exceeds u32"))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&FLEET_HINTS_MAGIC);
    out.extend_from_slice(&FLEET_HINTS_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder at 12..16
    out.extend_from_slice(&cluster_id.to_le_bytes());
    out.extend_from_slice(&partitions.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&node_count.to_le_bytes());
    for b in entries {
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b);
    }
    for b in nodes {
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b);
    }

    let crc = crc32c_append(crc32c(&out[..12]), &out[16..]);
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Decodes and validates a binary placement hint snapshot, returning
/// `(cluster_id, table)` with all loaded entries tagged [`Source::Hint`].
pub fn decode_fleet_hints(bytes: &[u8]) -> Result<(u64, Table), FleetError> {
    decode_fleet_hints_inner(bytes, None)
}

fn decode_fleet_hints_inner(
    bytes: &[u8],
    expected: Option<(u64, u32)>,
) -> Result<(u64, Table), FleetError> {
    let corrupt = |detail: String| FleetError::Corrupt {
        file: FLEET_HINTS_NAME.to_owned(),
        detail,
    };
    if bytes.len() > MAX_FLEET_HINTS_BYTES {
        return Err(corrupt(format!(
            "length {} exceeds limit {MAX_FLEET_HINTS_BYTES}",
            bytes.len()
        )));
    }
    if bytes.len() < 16 {
        return Err(corrupt(format!(
            "truncated header ({} bytes, need at least 16)",
            bytes.len()
        )));
    }
    if bytes[..8] != FLEET_HINTS_MAGIC {
        return Err(corrupt("invalid hint file magic".to_owned()));
    }
    let version = read_u32_le(bytes, 8);
    let stored_crc = read_u32_le(bytes, 12);
    let actual_crc = crc32c_append(crc32c(&bytes[..12]), &bytes[16..]);
    if actual_crc != stored_crc {
        return Err(corrupt(format!(
            "checksum mismatch: stored {stored_crc:#010x}, computed {actual_crc:#010x}"
        )));
    }
    if version > FLEET_HINTS_VERSION {
        return Err(FleetError::UnsupportedVersion {
            file: FLEET_HINTS_NAME.to_owned(),
            version,
        });
    }
    if version != FLEET_HINTS_VERSION {
        return Err(corrupt(format!("invalid hint format version {version}")));
    }
    if bytes.len() < HINTS_HEADER_LEN {
        return Err(corrupt(format!(
            "truncated v1 header ({} bytes, need at least {HINTS_HEADER_LEN})",
            bytes.len()
        )));
    }

    let cluster_id = read_u64_le(bytes, 16);
    let partitions = read_u32_le(bytes, 24);
    let entry_count = read_u32_le(bytes, 28);
    let node_count = read_u32_le(bytes, 32);

    if partitions == 0 || partitions > MAX_FLEET_PARTITIONS {
        return Err(corrupt(format!(
            "partitions {partitions} outside 1..={MAX_FLEET_PARTITIONS}"
        )));
    }
    if entry_count > partitions {
        return Err(corrupt(format!(
            "entry_count {entry_count} exceeds partitions {partitions}"
        )));
    }
    if (node_count as usize) > MAX_HINT_NODES {
        return Err(corrupt(format!(
            "node_count {node_count} exceeds limit {MAX_HINT_NODES}"
        )));
    }

    // Verify expected cluster and partition count BEFORE allocating `Table::new(partitions)`.
    if let Some((expected_cluster, expected_partitions)) = expected {
        if cluster_id != expected_cluster {
            return Err(FleetError::ConfigMismatch {
                field: "cluster_id",
                expected: expected_cluster.to_string(),
                stored: cluster_id.to_string(),
            });
        }
        if partitions != expected_partitions {
            return Err(FleetError::ConfigMismatch {
                field: "partitions",
                expected: expected_partitions.to_string(),
                stored: partitions.to_string(),
            });
        }
    }

    let mut cursor = ByteCursor::new(bytes, HINTS_HEADER_LEN);
    let total_items = u64::from(entry_count).saturating_add(u64::from(node_count));
    if total_items.saturating_mul(MIN_HINT_ITEM_BYTES) > cursor.remaining() as u64 {
        return Err(corrupt(
            "declared entry/node counts exceed remaining bytes".to_owned(),
        ));
    }

    let mut table = Table::new(partitions)?;
    let mut prev_partition: Option<u32> = None;
    for _ in 0..entry_count {
        let len = usize::from(cursor.u16().map_err(corrupt)?);
        if len == 0 || len > MAX_ENTRY {
            return Err(corrupt(format!(
                "partition hint entry length {len} outside 1..={MAX_ENTRY}"
            )));
        }
        let raw = cursor.take(len).map_err(corrupt)?;
        let entry = Entry::decode(raw).map_err(|e| corrupt(e.to_string()))?;
        if entry.partition() >= partitions {
            return Err(corrupt(format!(
                "partition hint entry {} out of range for {partitions} partitions",
                entry.partition()
            )));
        }
        if let Some(prev) = prev_partition
            && entry.partition() <= prev
        {
            return Err(corrupt(
                "partition hint entries are not in strictly ascending partition order".to_owned(),
            ));
        }
        prev_partition = Some(entry.partition());
        let _ = table.merge(entry, Source::Hint)?;
    }

    let mut prev_node: Option<NodeId> = None;
    for _ in 0..node_count {
        let len = usize::from(cursor.u16().map_err(corrupt)?);
        if len == 0 || len > MAX_ENTRY {
            return Err(corrupt(format!(
                "node hint entry length {len} outside 1..={MAX_ENTRY}"
            )));
        }
        let raw = cursor.take(len).map_err(corrupt)?;
        let entry = NodeEntry::decode(raw).map_err(|e| corrupt(e.to_string()))?;
        if let Some(prev) = prev_node
            && entry.node() <= prev
        {
            return Err(corrupt(
                "node hint entries are not in strictly ascending node order".to_owned(),
            ));
        }
        prev_node = Some(entry.node());
        let _ = table.merge_node(entry, Source::Hint);
    }

    if cursor.remaining() != 0 {
        return Err(corrupt(format!(
            "unexpected {} trailing bytes in hint file",
            cursor.remaining()
        )));
    }

    Ok((cluster_id, table))
}

/// Persists `table` for `cluster_id` atomically to [`FLEET_HINTS_NAME`] via
/// temporary write, file sync, rename, and directory sync.
///
/// Never retries any failed write, sync, rename, or directory sync.
pub fn save_fleet_hints(dir: &dyn Dir, cluster_id: u64, table: &Table) -> Result<(), FleetError> {
    let bytes = encode_fleet_hints(cluster_id, table)?;
    write_copy_atomic(dir, FLEET_HINTS_NAME, FLEET_HINTS_TEMP_NAME, &bytes)
}

/// Loads the optional placement table hint snapshot from [`FLEET_HINTS_NAME`].
///
/// A missing hint file returns `None` silently. Any corruption, unknown version,
/// cluster/partition mismatch, or read I/O error is ignored gracefully (never
/// blocking node startup) and increments the corresponding warning counter in
/// `stats` when supplied.
pub fn load_fleet_hints(
    dir: &dyn Dir,
    expected_cluster_id: u64,
    expected_partitions: u32,
    stats: Option<&FleetHintStats>,
) -> Option<Table> {
    let file = match dir.open(FLEET_HINTS_NAME) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => {
            if let Some(s) = stats {
                s.ignored_io.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
    };

    let len = match file.len() {
        Ok(n) => n,
        Err(_) => {
            if let Some(s) = stats {
                s.ignored_io.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
    };
    if len > MAX_FLEET_HINTS_BYTES as u64 {
        if let Some(s) = stats {
            s.ignored_corrupt.fetch_add(1, Ordering::Relaxed);
        }
        return None;
    }

    let mut buf = vec![0u8; len as usize];
    match read_exact_all(&*file, &mut buf) {
        Ok(ReadAll::Full) => {}
        Ok(ReadAll::ShortEof) => {
            if let Some(s) = stats {
                s.ignored_corrupt.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
        Err(_) => {
            if let Some(s) = stats {
                s.ignored_io.fetch_add(1, Ordering::Relaxed);
            }
            return None;
        }
    }

    match decode_fleet_hints_inner(&buf, Some((expected_cluster_id, expected_partitions))) {
        Ok((_, table)) => Some(table),
        Err(FleetError::ConfigMismatch { .. }) => {
            if let Some(s) = stats {
                s.ignored_mismatch.fetch_add(1, Ordering::Relaxed);
            }
            None
        }
        Err(_) => {
            if let Some(s) = stats {
                s.ignored_corrupt.fetch_add(1, Ordering::Relaxed);
            }
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Startup placement table seeding
// ---------------------------------------------------------------------------

/// Seeds a placement [`Table`] at node startup in the rank order:
///
/// 1. Own partition records (`own_records`, applied via [`Table::write_own`]
///    with [`Source::Own`]).
/// 2. Persisted hint table (`hints`, applied with [`Source::Hint`]).
/// 3. Formation placement from `fleet` ([`Source::Formation`], lowest rank,
///    populated only for partitions absent from both `own_records` and `hints`).
///
/// Own records inherit any higher correction `count` recorded in `hints` when
/// their `(epoch, view)` is at least the hint's, raise the slot source to
/// [`Source::Own`] on exact match, and never override a higher
/// `(count, epoch, view)` entry from `hints`.
pub fn seed_placement_table(
    fleet: &FleetBlock,
    own_records: impl IntoIterator<Item = Entry>,
    hints: Option<&Table>,
) -> Result<Table, FleetError> {
    fleet.validate()?;
    let mut table = Table::new(fleet.partitions)?;

    // 1. Seed from the hint snapshot first so `Table::write_own` below can adopt
    //    any raised correction count on matching or newer own records while
    //    preserving strictly higher `(count, epoch, view)` entries.
    if let Some(hint_table) = hints {
        if hint_table.partitions() != fleet.partitions {
            return Err(FleetError::ConfigMismatch {
                field: "hint_table.partitions",
                expected: fleet.partitions.to_string(),
                stored: hint_table.partitions().to_string(),
            });
        }
        for p in 0..fleet.partitions {
            if let Some(slot) = hint_table.get(p) {
                let _ = table.merge(slot.entry().clone(), Source::Hint)?;
            }
        }
        for node_slot in hint_table.nodes() {
            let _ = table.merge_node(node_slot.entry().clone(), Source::Hint);
        }
    }

    // 2. Apply the node's own partition records at `Source::Own`.
    for own in own_records {
        let _ = table.write_own(own)?;
    }

    // 3. Fill remaining unknown partitions from the fleet block's formation
    //    placement at `Source::Formation` (strictly lowest rank; never replaces
    //    any own record or hint entry regardless of hash tie-break).
    for p in 0..fleet.partitions {
        if table.get(p).is_none() {
            let entry = fleet.formation_entry(p)?;
            let _ = table.merge(entry, Source::Formation)?;
        }
    }

    Ok(table)
}

// ---------------------------------------------------------------------------
// Internal I/O and binary parsing helpers
// ---------------------------------------------------------------------------

enum CopyParse {
    Intact(FleetBlock),
    UnsupportedVersion(u32),
    Corrupt(String),
}

enum CopyState {
    Missing,
    Intact { block: FleetBlock, bytes: Vec<u8> },
    UnsupportedVersion(u32),
    Corrupt(String),
}

impl CopyState {
    fn generation(&self) -> Option<u64> {
        match self {
            CopyState::Intact { block, .. } => Some(block.generation),
            _ => None,
        }
    }
}

enum ReadAll {
    Full,
    ShortEof,
}

fn io_err(op: &'static str, file: &str, source: io::Error) -> FleetError {
    FleetError::Io {
        op,
        file: file.to_owned(),
        source,
    }
}

fn remove_if_exists(dir: &dyn Dir, name: &str) -> Result<(), FleetError> {
    match dir.remove(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("remove", name, e)),
    }
}

/// Atomically writes `bytes` to `target_name` via `temp_name`:
/// remove stale temp -> create temp -> write_at(0) -> file.sync -> rename -> dir.sync.
///
/// Zero retries on any error.
fn write_copy_atomic(
    dir: &dyn Dir,
    target_name: &str,
    temp_name: &str,
    bytes: &[u8],
) -> Result<(), FleetError> {
    remove_if_exists(dir, temp_name)?;
    let mut file = dir
        .create(temp_name)
        .map_err(|e| io_err("create", temp_name, e))?;
    file.write_at(0, bytes)
        .map_err(|e| io_err("write", temp_name, e))?;
    file.sync().map_err(|e| io_err("sync", temp_name, e))?;
    drop(file);
    dir.rename(temp_name, target_name)
        .map_err(|e| io_err("rename", target_name, e))?;
    dir.sync().map_err(|e| io_err("dir_sync", target_name, e))?;
    Ok(())
}

fn read_exact_all(file: &dyn File, buf: &mut [u8]) -> io::Result<ReadAll> {
    let mut at = 0usize;
    while at < buf.len() {
        let n = file.read_at(at as u64, &mut buf[at..])?;
        if n == 0 {
            return Ok(ReadAll::ShortEof);
        }
        at += n;
    }
    Ok(ReadAll::Full)
}

fn read_copy(dir: &dyn Dir, name: &str) -> Result<CopyState, FleetError> {
    let file = match dir.open(name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(CopyState::Missing),
        Err(e) => return Err(io_err("open", name, e)),
    };
    let len = file.len().map_err(|e| io_err("len", name, e))?;
    if len > MAX_FLEET_BLOCK_BYTES as u64 {
        return Ok(CopyState::Corrupt(format!(
            "length {len} exceeds limit {MAX_FLEET_BLOCK_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len as usize];
    match read_exact_all(&*file, &mut buf).map_err(|e| io_err("read", name, e))? {
        ReadAll::ShortEof => {
            return Ok(CopyState::Corrupt(
                "file ended early before declared length".to_owned(),
            ));
        }
        ReadAll::Full => {}
    }
    match decode_fleet_copy(&buf) {
        CopyParse::Intact(block) => Ok(CopyState::Intact { block, bytes: buf }),
        CopyParse::UnsupportedVersion(v) => Ok(CopyState::UnsupportedVersion(v)),
        CopyParse::Corrupt(detail) => Ok(CopyState::Corrupt(detail)),
    }
}

fn decode_fleet_copy(bytes: &[u8]) -> CopyParse {
    if bytes.len() > MAX_FLEET_BLOCK_BYTES {
        return CopyParse::Corrupt(format!(
            "length {} exceeds limit {MAX_FLEET_BLOCK_BYTES}",
            bytes.len()
        ));
    }
    if bytes.len() < 16 {
        return CopyParse::Corrupt(format!(
            "truncated fleet block ({} bytes, need at least 16)",
            bytes.len()
        ));
    }
    if bytes[..8] != FLEET_BLOCK_MAGIC {
        return CopyParse::Corrupt("invalid fleet block magic".to_owned());
    }
    let version = read_u32_le(bytes, 8);
    let stored_crc = read_u32_le(bytes, 12);
    let actual_crc = crc32c_append(crc32c(&bytes[..12]), &bytes[16..]);
    if actual_crc != stored_crc {
        return CopyParse::Corrupt(format!(
            "checksum mismatch: stored {stored_crc:#010x}, computed {actual_crc:#010x}"
        ));
    }
    if version > FLEET_BLOCK_VERSION {
        return CopyParse::UnsupportedVersion(version);
    }
    if version != FLEET_BLOCK_VERSION {
        return CopyParse::Corrupt(format!("invalid fleet block version {version}"));
    }
    if bytes.len() < MIN_FLEET_BLOCK_BYTES {
        return CopyParse::Corrupt(format!(
            "truncated v1 fleet block ({} bytes, need at least {MIN_FLEET_BLOCK_BYTES})",
            bytes.len()
        ));
    }

    let generation = read_u64_le(bytes, 16);
    if generation == 0 {
        return CopyParse::Corrupt("generation must be at least 1".to_owned());
    }
    let cluster_id = read_u64_le(bytes, 24);
    let node_id = read_u16_le(bytes, 32);
    if node_id == u16::MAX {
        return CopyParse::Corrupt("node_id 65535 is reserved".to_owned());
    }
    let reserved = read_u16_le(bytes, 34);
    if reserved != 0 {
        return CopyParse::Corrupt(format!("non-zero reserved header bytes {reserved:#06x}"));
    }
    let partitions = read_u32_le(bytes, 36);
    if partitions == 0 || partitions > MAX_FLEET_PARTITIONS {
        return CopyParse::Corrupt(format!(
            "partitions {partitions} outside 1..={MAX_FLEET_PARTITIONS}"
        ));
    }
    let mut seed_bytes = [0u8; 16];
    seed_bytes.copy_from_slice(&bytes[40..56]);
    let routing_seed = RoutingSeed::from_bytes(seed_bytes);
    let formatted_at_ms = read_u64_le(bytes, 56);

    let mut cursor = ByteCursor::new(bytes, 64);
    let rule_len = match cursor.u8() {
        Ok(n) => usize::from(n),
        Err(why) => return CopyParse::Corrupt(why),
    };
    if rule_len == 0 || rule_len > 3 {
        return CopyParse::Corrupt(format!("invalid partition_rule byte length {rule_len}"));
    }
    let rule_slice = match cursor.take(rule_len) {
        Ok(s) => s,
        Err(why) => return CopyParse::Corrupt(why),
    };
    let Some(partition_rule) = PartitionRule::from_wire_parts(rule_slice[0], &rule_slice[1..])
    else {
        return CopyParse::Corrupt("malformed or unknown partition_rule encoding".to_owned());
    };

    let body_len = match cursor.u32() {
        Ok(n) => n as usize,
        Err(why) => return CopyParse::Corrupt(why),
    };
    if body_len != cursor.remaining() {
        return CopyParse::Corrupt(format!(
            "body_len {body_len} disagrees with remaining {} bytes",
            cursor.remaining()
        ));
    }
    if u64::from(partitions).saturating_mul(MIN_PARTITION_RECORD_BYTES) > cursor.remaining() as u64
    {
        return CopyParse::Corrupt(
            "declared partition count exceeds remaining formation bytes".to_owned(),
        );
    }

    let mut formation = Vec::with_capacity(partitions as usize);
    for _ in 0..partitions {
        let count = match cursor.u8() {
            Ok(n) => usize::from(n),
            Err(why) => return CopyParse::Corrupt(why),
        };
        if count == 0 || count > MAX_FORMATION_MEMBERS {
            return CopyParse::Corrupt(format!(
                "partition member count {count} outside 1..={MAX_FORMATION_MEMBERS}"
            ));
        }
        if (count as u64).saturating_mul(MIN_MEMBER_RECORD_BYTES) > cursor.remaining() as u64 {
            return CopyParse::Corrupt("member count exceeds remaining formation bytes".to_owned());
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let member_node = match cursor.u16() {
                Ok(n) => n,
                Err(why) => return CopyParse::Corrupt(why),
            };
            if member_node == u16::MAX {
                return CopyParse::Corrupt("formation member node_id 65535 is reserved".to_owned());
            }
            if members
                .iter()
                .any(|m: &FleetMember| m.node_id == member_node)
            {
                return CopyParse::Corrupt(format!(
                    "duplicate formation member node_id {member_node}"
                ));
            }
            let peer_addr = match cursor.req_str("peer_addr") {
                Ok(s) => s,
                Err(why) => return CopyParse::Corrupt(why),
            };
            let client_addr = match cursor.opt_str("client_addr") {
                Ok(s) => s,
                Err(why) => return CopyParse::Corrupt(why),
            };
            let admin_addr = match cursor.opt_str("admin_addr") {
                Ok(s) => s,
                Err(why) => return CopyParse::Corrupt(why),
            };
            members.push(FleetMember {
                node_id: member_node,
                peer_addr,
                client_addr,
                admin_addr,
            });
        }
        formation.push(members);
    }

    if cursor.remaining() != 0 {
        return CopyParse::Corrupt(format!(
            "unexpected {} trailing bytes in fleet block",
            cursor.remaining()
        ));
    }

    CopyParse::Intact(FleetBlock {
        generation,
        cluster_id,
        node_id,
        partitions,
        routing_seed,
        partition_rule,
        formatted_at_ms,
        formation,
    })
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(text) => put_str(out, text),
        None => out.extend_from_slice(&0u16.to_le_bytes()),
    }
}

fn read_u16_le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn read_u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn read_u64_le(bytes: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(a)
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> ByteCursor<'a> {
        ByteCursor { bytes, pos }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| format!("unexpected EOF reading {n} bytes at offset {}", self.pos))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn req_str(&mut self, label: &'static str) -> Result<String, String> {
        let len = usize::from(self.u16()?);
        if len == 0 || len > MAX_ADDR_BYTES {
            return Err(format!("{label} length {len} outside 1..={MAX_ADDR_BYTES}"));
        }
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| format!("{label} is not valid UTF-8"))
    }

    fn opt_str(&mut self, label: &'static str) -> Result<Option<String>, String> {
        let len = usize::from(self.u16()?);
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_ADDR_BYTES {
            return Err(format!("{label} length {len} exceeds {MAX_ADDR_BYTES}"));
        }
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(|s| Some(s.to_owned()))
            .map_err(|_| format!("{label} is not valid UTF-8"))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn sample_block() -> FleetBlock {
        let nodes = [
            FleetMember::new(
                0,
                "127.0.0.1:7100",
                Some("127.0.0.1:8100".to_owned()),
                Some("127.0.0.1:9100".to_owned()),
            )
            .unwrap(),
            FleetMember::new(1, "127.0.0.1:7101", Some("127.0.0.1:8101".to_owned()), None).unwrap(),
            FleetMember::new(2, "127.0.0.1:7102", None, None).unwrap(),
        ];
        let formation = FleetBlock::formation_from_ring(&nodes, 4, 3).unwrap();
        FleetBlock {
            generation: 1,
            cluster_id: 42,
            node_id: 1,
            partitions: 4,
            routing_seed: RoutingSeed::from_bytes([0xA5; 16]),
            partition_rule: PartitionRule::prefix(b':', 2).unwrap(),
            formatted_at_ms: 1_700_000_000_000,
            formation,
        }
    }

    #[test]
    fn fleet_block_encode_decode_round_trip_and_secret_redaction() {
        let block = sample_block();
        let bytes = block.encode().unwrap();
        let decoded = FleetBlock::decode(&bytes).unwrap();
        assert_eq!(decoded, block);
        // Debug output must never leak the raw 16-byte routing seed.
        let dbg = format!("{decoded:?}");
        assert!(!dbg.contains("a5a5a5a5"));
        assert!(!dbg.contains("165, 165, 165"));
    }

    #[test]
    fn fleet_block_rejects_unknown_future_version_when_checksum_matches() {
        let block = sample_block();
        let mut bytes = block.encode().unwrap();
        bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        let crc = crc32c_append(crc32c(&bytes[..12]), &bytes[16..]);
        bytes[12..16].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            FleetBlock::decode(&bytes),
            Err(FleetError::UnsupportedVersion { version: 2, .. })
        ));
    }
}
