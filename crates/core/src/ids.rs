//! Identifiers, positions and time.

use std::fmt;

/// Monotonic time in nanoseconds since the runtime started.
///
/// It is passed in to every state machine. No state machine reads a clock.
pub type Nanos = u64;

/// Wall-clock time in nanoseconds since the Unix epoch, as stamped on a log
/// record when its command was decided.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

/// Index of a partition. A partition is the unit of ordering and has exactly
/// one writer.
pub type PartitionId = u32;

/// Position of a record in one partition's log.
///
/// The first record is 1. Zero means "nothing yet".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lsn(pub u64);

impl Lsn {
    /// The position before the first record.
    pub const ZERO: Lsn = Lsn(0);

    /// The position after this one.
    #[inline]
    pub fn next(self) -> Lsn {
        Lsn(self.0 + 1)
    }
}

impl fmt::Display for Lsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Partition incarnation number: incremented when a view change waives the
/// memory-holder quorum so older incarnations can be distinguished from the
/// current one without confusing an incarnation with a [`PartitionId`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Incarnation(pub u32);

impl Incarnation {
    /// The initial incarnation before any waiver.
    pub const ZERO: Incarnation = Incarnation(0);

    /// Returns the raw incarnation number.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Incarnation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A point in the whole log: a partition and a position in it.
///
/// Replies carry one, and a later read can ask to wait for it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Position {
    /// The partition.
    pub partition: PartitionId,
    /// The position in that partition's log.
    pub lsn: Lsn,
}

/// A client-chosen key that makes a command safe to repeat.
///
/// The engine remembers recent keys with their replies. A repeat gets the
/// stored reply and writes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdemKey(pub u128);

/// A stable 64-bit hash of a routing key (FNV-1a followed by a finalizer).
///
/// This function is part of the on-disk contract. It decides which partition
/// owns a key, so it must never change for a log that already has data.
#[inline]
pub fn hash64(key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

/// Why a routing key or prefix configuration was rejected by [`PartitionRule`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlacementKeyError {
    /// The extracted placement key is empty.
    Empty,
    /// The extracted placement key is longer than
    /// [`PartitionRule::MAX_PLACEMENT_KEY_LEN`] (255) bytes.
    TooLong,
    /// A [`PartitionRule::Prefix`] rule named a field count outside `1..=4`.
    InvalidFields(u8),
}

impl fmt::Display for PlacementKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlacementKeyError::Empty => f.write_str("placement key is empty"),
            PlacementKeyError::TooLong => write!(
                f,
                "placement key exceeds {} bytes",
                PartitionRule::MAX_PLACEMENT_KEY_LEN
            ),
            PlacementKeyError::InvalidFields(fields) => write!(
                f,
                "prefix partition rule fields must be in {}..={}, got {fields}",
                PartitionRule::MIN_FIELDS,
                PartitionRule::MAX_FIELDS
            ),
        }
    }
}

impl std::error::Error for PlacementKeyError {}

/// How a routing key is turned into the placement key hashed to pick its
/// partition.
///
/// A data directory records its partition rule beside its partition count and
/// routing seed when first created, and refuses to open under a different
/// rule. Directories created before partition rules existed default to
/// [`PartitionRule::WholeKey`].
///
/// ```
/// use zero_rs_core::PartitionRule;
///
/// let rule = PartitionRule::prefix(0x1F, 2).unwrap();
/// assert_eq!(
///     rule.placement_key(b"acme\x1Froom-1\x1Fmsg-9").unwrap(),
///     b"acme\x1Froom-1"
/// );
/// assert_eq!(rule.placement_key(b"acme\x1Froom-1").unwrap(), b"acme\x1Froom-1");
/// ```
///
/// ```compile_fail,E0004
/// use zero_rs_core::PartitionRule;
///
/// fn tag(rule: PartitionRule) -> u8 {
///     match rule {
///         PartitionRule::WholeKey => 0,
///         PartitionRule::Prefix { fields, .. } => fields,
///     }
/// }
/// ```
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartitionRule {
    /// Hash the whole routing key. This is the default and matches directories
    /// created before partition rules existed.
    #[default]
    WholeKey,
    /// Hash the bytes before the `fields`-th occurrence of `separator`
    /// (`fields` in `1..=4`). A key with fewer than `fields` separator bytes
    /// is its own placement key.
    ///
    /// Under this rule, [`PartitionRule::placement_key`] (and the gateway)
    /// refuses an empty placement key or one longer than
    /// [`PartitionRule::MAX_PLACEMENT_KEY_LEN`] (255) bytes.
    Prefix {
        /// The byte separating fields in a routing key (for example `0x1F`).
        separator: u8,
        /// How many leading fields form the placement key (`1..=4`).
        fields: u8,
    },
}

impl PartitionRule {
    /// Longest valid placement key under [`PartitionRule::Prefix`], in bytes.
    pub const MAX_PLACEMENT_KEY_LEN: usize = 255;

    /// Smallest valid field count for [`PartitionRule::Prefix`].
    pub const MIN_FIELDS: u8 = 1;

    /// Largest valid field count for [`PartitionRule::Prefix`].
    pub const MAX_FIELDS: u8 = 4;

    /// Builds a validated [`PartitionRule::Prefix`], rejecting `fields`
    /// outside `1..=4`.
    pub const fn prefix(separator: u8, fields: u8) -> Result<PartitionRule, PlacementKeyError> {
        let rule = PartitionRule::Prefix { separator, fields };
        match rule.validate() {
            Ok(()) => Ok(rule),
            Err(err) => Err(err),
        }
    }

    /// Whether this rule's parameters are valid (`fields` in `1..=4` for
    /// [`PartitionRule::Prefix`]).
    pub const fn is_valid(self) -> bool {
        self.validate().is_ok()
    }

    /// Checks that this rule's parameters are valid (`fields` in `1..=4` for
    /// [`PartitionRule::Prefix`]).
    pub const fn validate(self) -> Result<(), PlacementKeyError> {
        match self {
            PartitionRule::WholeKey => Ok(()),
            PartitionRule::Prefix {
                fields: Self::MIN_FIELDS..=Self::MAX_FIELDS,
                ..
            } => Ok(()),
            PartitionRule::Prefix { fields, .. } => Err(PlacementKeyError::InvalidFields(fields)),
        }
    }

    /// Extracts the placement key for `key` under this rule.
    ///
    /// Under [`PartitionRule::WholeKey`], returns `Ok(key)` unchanged with no
    /// extra scan or length cap beyond the gateway's key size limit.
    ///
    /// Under [`PartitionRule::Prefix`], performs a single zero-allocation
    /// forward byte scan of at most `MAX_PLACEMENT_KEY_LEN + 1` bytes for the
    /// `fields`-th `separator`, returning [`PlacementKeyError::Empty`] if the
    /// resulting slice is empty, [`PlacementKeyError::TooLong`] if it exceeds
    /// 255 bytes, or [`PlacementKeyError::InvalidFields`] if `fields` is not
    /// in `1..=4`.
    #[inline]
    pub fn placement_key<'a>(&self, key: &'a [u8]) -> Result<&'a [u8], PlacementKeyError> {
        match *self {
            PartitionRule::WholeKey => Ok(key),
            PartitionRule::Prefix { separator, fields } => {
                if !matches!(fields, Self::MIN_FIELDS..=Self::MAX_FIELDS) {
                    return Err(PlacementKeyError::InvalidFields(fields));
                }
                let mut seen = 0u8;
                for (i, &b) in key.iter().take(Self::MAX_PLACEMENT_KEY_LEN + 1).enumerate() {
                    if b == separator {
                        seen += 1;
                        if seen == fields {
                            if i == 0 {
                                return Err(PlacementKeyError::Empty);
                            }
                            return Ok(&key[..i]);
                        }
                    }
                }
                if key.is_empty() {
                    return Err(PlacementKeyError::Empty);
                }
                if key.len() > Self::MAX_PLACEMENT_KEY_LEN {
                    return Err(PlacementKeyError::TooLong);
                }
                Ok(key)
            }
        }
    }

    /// Extracts the slice hashed to choose a partition without allocation.
    #[inline]
    fn slice_for_hash<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        match *self {
            PartitionRule::WholeKey => key,
            PartitionRule::Prefix { separator, fields } => {
                if fields == 0 {
                    return b"";
                }
                let mut seen = 0u8;
                for (i, &b) in key.iter().enumerate() {
                    if b == separator {
                        seen += 1;
                        if seen == fields {
                            return &key[..i];
                        }
                    }
                }
                key
            }
        }
    }

    /// The partition that owns `key` when there are `partitions` partitions
    /// and no routing seed ([`hash64`]).
    #[inline]
    pub fn partition_of(&self, key: &[u8], partitions: u32) -> PartitionId {
        debug_assert!(partitions > 0);
        (hash64(self.slice_for_hash(key)) % u64::from(partitions)) as PartitionId
    }

    /// The partition that owns `key` when there are `partitions` partitions
    /// under `seed` ([`hash64`] for [`RoutingSeed::NONE`], otherwise
    /// [`siphash13`] under `seed.routing_key()`).
    #[inline]
    pub fn partition_of_seeded(
        &self,
        seed: RoutingSeed,
        key: &[u8],
        partitions: u32,
    ) -> PartitionId {
        debug_assert!(partitions > 0);
        let target = self.slice_for_hash(key);
        let hash = if seed.is_none() {
            hash64(target)
        } else {
            let routing_key = seed.routing_key();
            siphash13(&routing_key, target)
        };
        (hash % u64::from(partitions)) as PartitionId
    }

    /// Encodes this rule into wire bytes: `[0]` for [`WholeKey`](Self::WholeKey),
    /// or `[1, separator, fields]` for [`Prefix`](Self::Prefix).
    pub const fn to_wire_bytes(self) -> Result<([u8; 3], usize), PlacementKeyError> {
        match self {
            PartitionRule::WholeKey => Ok(([0, 0, 0], 1)),
            PartitionRule::Prefix {
                separator,
                fields: fields @ Self::MIN_FIELDS..=Self::MAX_FIELDS,
            } => Ok(([1, separator, fields], 3)),
            PartitionRule::Prefix { fields, .. } => Err(PlacementKeyError::InvalidFields(fields)),
        }
    }

    /// Decodes a partition rule from its wire tag and trailing payload bytes,
    /// returning `None` if the tag is unknown, the length is wrong, or
    /// `fields` is outside `1..=4`.
    pub fn from_wire_parts(tag: u8, rest: &[u8]) -> Option<PartitionRule> {
        match (tag, rest) {
            (0, []) => Some(PartitionRule::WholeKey),
            (1, &[separator, fields @ Self::MIN_FIELDS..=Self::MAX_FIELDS]) => {
                Some(PartitionRule::Prefix { separator, fields })
            }
            _ => None,
        }
    }
}

impl fmt::Display for PartitionRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            PartitionRule::WholeKey => f.write_str("whole-key"),
            PartitionRule::Prefix { separator, fields } => {
                write!(f, "prefix 0x{separator:02x} {fields}")
            }
        }
    }
}

/// The partition that owns `key` when there are `partitions` partitions.
///
/// Applies [`PartitionRule::WholeKey`] only; under any other rule this returns
/// the wrong partition.
#[deprecated(note = "use PartitionRule::partition_of; this function applies WholeKey only")]
#[inline]
pub fn partition_of(key: &[u8], partitions: u32) -> PartitionId {
    PartitionRule::WholeKey.partition_of(key, partitions)
}

/// SipHash-1-3 of `bytes` under `key`, with 64 bits of output: the keyed hash
/// that places a routing key under a directory's routing seed. Its values are
/// part of the on-disk contract of a directory with a seed, as [`hash64`]'s
/// are of one without.
#[inline]
pub fn siphash13(key: &[u8; 16], bytes: &[u8]) -> u64 {
    sip::<1, 3>(key, bytes, false).0
}

/// SipHash-2-4 of `bytes` under `key`, with 128 bits of output, the variant
/// of the reference implementation's test vectors: the keyed hash that
/// derives idempotency keys from what a protocol carries. The first 64 bits
/// of the reference output are the low half.
#[inline]
pub fn siphash24_128(key: &[u8; 16], bytes: &[u8]) -> u128 {
    let (low, high) = sip::<2, 4>(key, bytes, true);
    u128::from(low) | (u128::from(high) << 64)
}

/// A directory's routing seed: 128 secret bits, made at random with the
/// directory, kept beside its partition count and fixed for the life of its
/// data. It is never a key itself. It gives two subkeys, each the 128-bit
/// keyed hash ([`siphash24_128`]) of its own label under the seed: the routing
/// key, which places keys on partitions ([`siphash13`]), and the derivation
/// key, which makes idempotency keys from what a protocol carries. Only the
/// routing key is ever told outside the servers, so telling it weakens
/// nothing of the derived keys.
///
/// [`RoutingSeed::NONE`] is the seed of a directory made before seeds: its keys are
/// placed by [`hash64`], and its derived keys are made as before.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoutingSeed([u8; 16]);

impl RoutingSeed {
    /// The seed of a directory made before seeds.
    pub const NONE: RoutingSeed = RoutingSeed([0; 16]);

    /// The seed whose 16 bytes these are, in the order the hash reads a key.
    pub const fn from_bytes(bytes: [u8; 16]) -> RoutingSeed {
        RoutingSeed(bytes)
    }

    /// The seed's 16 bytes, to keep with the directory. They are the secret.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    /// Whether this is the seed of a directory made before seeds.
    pub fn is_none(self) -> bool {
        self == RoutingSeed::NONE
    }

    /// The key that places routing keys on partitions.
    pub fn routing_key(self) -> [u8; 16] {
        siphash24_128(&self.0, ROUTING_LABEL).to_le_bytes()
    }

    /// The key that makes idempotency keys from what a protocol carries. It
    /// never leaves the servers.
    pub fn derivation_key(self) -> [u8; 16] {
        siphash24_128(&self.0, DERIVATION_LABEL).to_le_bytes()
    }

    /// Eight bytes that tell two seeds apart and nothing of either: what the
    /// nodes of a group compare to find that they share one.
    pub fn fingerprint(self) -> u64 {
        siphash24_128(&self.0, FINGERPRINT_LABEL) as u64
    }
}

/// What a seed prints is its fingerprint, never the seed.
impl std::fmt::Debug for RoutingSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingSeed")
            .field("fingerprint", &format_args!("{:016x}", self.fingerprint()))
            .finish()
    }
}

/// Where keys go: the number of partitions, the routing key of the seed that
/// places keys on them, and the [`PartitionRule`] that extracts the placement
/// key. Made once, when the storage has said which seed and rule its keys were
/// placed with, and asked for every command.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Partitioner {
    partitions: u32,
    /// The seed's routing key; none for [`RoutingSeed::NONE`], whose keys
    /// are placed by [`hash64`].
    key: Option<[u8; 16]>,
    /// How a routing key is mapped to the bytes hashed.
    rule: PartitionRule,
}

impl Partitioner {
    /// Keys placed on `partitions` partitions with `seed` under
    /// [`PartitionRule::WholeKey`]. `partitions` is not 0.
    pub fn new(partitions: u32, seed: RoutingSeed) -> Partitioner {
        debug_assert!(partitions > 0);
        Partitioner {
            partitions,
            key: (!seed.is_none()).then(|| seed.routing_key()),
            rule: PartitionRule::WholeKey,
        }
    }

    /// Keys placed on `partitions` partitions as `placement` places them,
    /// where a server's hello told it: so a client places each key where
    /// that server does. Defaults to [`PartitionRule::WholeKey`]; chain
    /// [`with_rule`](Self::with_rule) when the server uses another rule.
    /// `partitions` is not 0.
    pub fn with_routing_hash(partitions: u32, placement: RoutingHash) -> Partitioner {
        debug_assert!(partitions > 0);
        let key = match placement {
            RoutingHash::Hash64 => None,
            RoutingHash::SipHash13(key) => Some(key),
        };
        Partitioner {
            partitions,
            key,
            rule: PartitionRule::WholeKey,
        }
    }

    /// Applies `rule` to this partitioner, refusing invalid prefix field counts.
    pub fn with_rule(mut self, rule: PartitionRule) -> Result<Partitioner, PlacementKeyError> {
        rule.validate()?;
        self.rule = rule;
        Ok(self)
    }

    /// The partition rule used to turn routing keys into placement keys.
    pub fn rule(&self) -> PartitionRule {
        self.rule
    }

    /// How keys are placed, as a native listener that tells routing tells
    /// it: [`RoutingHash::SipHash13`] under the seed's routing key, or
    /// [`RoutingHash::Hash64`] for a directory made before seeds.
    pub fn routing_hash(&self) -> RoutingHash {
        match self.key {
            Some(key) => RoutingHash::SipHash13(key),
            None => RoutingHash::Hash64,
        }
    }

    /// The number of partitions.
    pub fn partitions(&self) -> u32 {
        self.partitions
    }

    /// Whether keys are placed with a seed: false for a directory made
    /// before seeds.
    pub fn is_seeded(&self) -> bool {
        self.key.is_some()
    }

    #[inline]
    fn partition_of_placement_key(&self, placement_key: &[u8]) -> PartitionId {
        let hash = match &self.key {
            Some(routing_key) => siphash13(routing_key, placement_key),
            None => hash64(placement_key),
        };
        (hash % u64::from(self.partitions)) as PartitionId
    }

    /// The partition that owns `key`.
    #[inline]
    pub fn partition_of(&self, key: &[u8]) -> PartitionId {
        let target = self.rule.slice_for_hash(key);
        self.partition_of_placement_key(target)
    }

    /// Routes `key` by extracting its placement key under [`Partitioner::rule`],
    /// asking `route` for an overriding partition, and falling back to this
    /// partitioner's hash when `route` returns `None` or an out-of-range
    /// partition identifier (`>= self.partitions()`).
    #[inline]
    pub fn route_with(
        &self,
        key: &[u8],
        route: impl FnOnce(&[u8]) -> Option<PartitionId>,
    ) -> Result<PartitionId, PlacementKeyError> {
        let placement_key = self.rule.placement_key(key)?;
        if let Some(partition) = route(placement_key)
            && partition < self.partitions
        {
            return Ok(partition);
        }
        Ok(self.partition_of_placement_key(placement_key))
    }

    /// Routes `key` using `app`'s [`App::route_key`](crate::App::route_key)
    /// hook when it names a valid partition (`< self.partitions()`), falling
    /// back to this partitioner's default hash otherwise.
    #[inline]
    pub fn route_for<A: crate::App>(
        &self,
        app: &A,
        key: &[u8],
    ) -> Result<PartitionId, PlacementKeyError> {
        self.route_with(key, |placement_key| app.route_key(placement_key))
    }
}

/// Routes `key` by asking `app`'s [`App::route_key`](crate::App::route_key)
/// hook for its placement key under `partitioner`'s rule, validating that any
/// returned partition is below `partitioner.partitions()`, and falling back to
/// `partitioner`'s default hash otherwise.
#[inline]
pub fn route_partition<A: crate::App>(
    app: &A,
    partitioner: &Partitioner,
    key: &[u8],
) -> Result<PartitionId, PlacementKeyError> {
    partitioner.route_for(app, key)
}

/// What a partitioner prints says whether it is seeded (and its rule when not
/// [`PartitionRule::WholeKey`]), never its key.
impl std::fmt::Debug for Partitioner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("Partitioner");
        out.field("partitions", &self.partitions)
            .field("seeded", &self.is_seeded());
        if self.rule != PartitionRule::WholeKey {
            out.field("rule", &self.rule);
        }
        out.finish()
    }
}

/// How keys are placed on partitions, as the native protocol's hello tells
/// it to a client that may route by key: the hash, named by its scheme
/// number, and the key it is taken under. What prints it names the hash,
/// never the key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RoutingHash {
    /// [`hash64`] of the key, which has no secret: a directory made before
    /// seeds, whose keys are placed as 0.2.0 placed them. Scheme 0, with no
    /// key.
    Hash64,
    /// [`siphash13`] under the seed's routing key. Scheme 1, with the
    /// key's 16 bytes.
    SipHash13([u8; 16]),
}

impl RoutingHash {
    /// The number a hello names the hash by.
    pub fn scheme(&self) -> u8 {
        match self {
            RoutingHash::Hash64 => 0,
            RoutingHash::SipHash13(_) => 1,
        }
    }

    /// The key the hash is taken under, as a hello carries it after the
    /// scheme: none for [`RoutingHash::Hash64`].
    pub fn key(&self) -> &[u8] {
        match self {
            RoutingHash::Hash64 => &[],
            RoutingHash::SipHash13(key) => key,
        }
    }

    /// The placement of scheme `scheme` with `key`, or `None` if this
    /// version does not know the scheme or the key is not as long as the
    /// scheme's.
    pub fn from_parts(scheme: u8, key: &[u8]) -> Option<RoutingHash> {
        match scheme {
            0 if key.is_empty() => Some(RoutingHash::Hash64),
            1 => key.try_into().ok().map(RoutingHash::SipHash13),
            _ => None,
        }
    }
}

/// What prints a placement names its hash, never its key.
impl std::fmt::Debug for RoutingHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoutingHash::Hash64 => f.write_str("Hash64"),
            RoutingHash::SipHash13(_) => f.write_str("SipHash13(..)"),
        }
    }
}

/// The protocol whose bytes an idempotency key is derived from. Its number
/// is the first byte of what is hashed, so one value carried by two
/// protocols gives two keys. The numbers are part of the on-disk contract
/// of a directory with a seed, since a derived key is kept with its command.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
#[repr(u8)]
pub enum IdemDomain {
    /// The value of an HTTP `idempotency-key` header field.
    Http = 1,
    /// The fourth level of an MQTT command topic.
    Mqtt = 2,
    /// An SMTP message: its content and its envelope.
    Smtp = 3,
    /// A JMAP request's id and the place of a call in the request.
    Jmap = 4,
}

/// Makes idempotency keys from what a protocol carries in place of one,
/// with the derivation key of a directory's routing seed
/// ([`RoutingSeed::derivation_key`]), which it never shows. One is made
/// where the seed is known, and the gateway asks it for a key whenever a
/// protocol hands it bytes to derive one from.
#[derive(Clone, Copy)]
pub struct IdemDeriver {
    /// The seed's derivation key; none for [`RoutingSeed::NONE`], whose keys
    /// are derived as 0.2.0 derived them.
    key: Option<[u8; 16]>,
}

impl IdemDeriver {
    /// The deriver of a directory made before seeds, which derives keys as
    /// 0.2.0 did.
    pub const NONE: IdemDeriver = IdemDeriver { key: None };

    /// The deriver of a directory whose routing seed is `seed`.
    pub fn new(seed: RoutingSeed) -> IdemDeriver {
        IdemDeriver {
            key: (!seed.is_none()).then(|| seed.derivation_key()),
        }
    }

    /// Whether keys are derived with a seed: false for a directory made
    /// before seeds.
    pub fn is_seeded(&self) -> bool {
        self.key.is_some()
    }

    /// The idempotency key that `input` gives in `domain`: SipHash-2-4 with
    /// 128 bits of output, keyed with the derivation key, of the domain's
    /// number followed by `input`. With no seed it is 0.2.0's key: the
    /// upper half [`hash64`] of the input behind the byte 1 and the lower
    /// half behind the byte 2, or 3 and 4 for [`IdemDomain::Jmap`]; HTTP,
    /// MQTT and SMTP then give one value one key.
    pub fn derive(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        let Some(key) = &self.key else {
            return unseeded(domain, input);
        };
        // Most inputs are short: a header field's value, a topic level, an
        // envelope. Those are hashed from the stack.
        let mut short = [0u8; 256];
        if input.len() < short.len() {
            short[0] = domain as u8;
            short[1..=input.len()].copy_from_slice(input);
            return IdemKey(siphash24_128(key, &short[..=input.len()]));
        }
        let mut long = Vec::with_capacity(input.len() + 1);
        long.push(domain as u8);
        long.extend_from_slice(input);
        IdemKey(siphash24_128(key, &long))
    }
}

/// 0.2.0's key for `input` carried by `domain`, which a directory made
/// before seeds keeps deriving: a command sent before an upgrade and sent
/// again after it finds its key.
fn unseeded(domain: IdemDomain, input: &[u8]) -> IdemKey {
    let (first, second) = match domain {
        IdemDomain::Jmap => (3, 4),
        IdemDomain::Http | IdemDomain::Mqtt | IdemDomain::Smtp => (1, 2),
    };
    let mut prefixed = Vec::with_capacity(input.len() + 1);
    prefixed.push(first);
    prefixed.extend_from_slice(input);
    let high = hash64(&prefixed);
    prefixed[0] = second;
    let low = hash64(&prefixed);
    IdemKey((u128::from(high) << 64) | u128::from(low))
}

/// What a deriver prints says whether it is seeded, never its key.
impl std::fmt::Debug for IdemDeriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdemDeriver")
            .field("seeded", &self.is_seeded())
            .finish()
    }
}

/// The labels of a seed's subkeys and fingerprint: part of the on-disk
/// contract of a directory with a seed, as the hashes are.
const ROUTING_LABEL: &[u8] = b"zero-rs routing key";
const DERIVATION_LABEL: &[u8] = b"zero-rs derivation key";
const FINGERPRINT_LABEL: &[u8] = b"zero-rs seed fingerprint";

/// SipHash with `C` rounds for each block of eight bytes and `D` to finish,
/// as its reference implementation computes it: the 64 bits of output, or,
/// when `wide`, the low and the high halves of 128.
#[inline]
fn sip<const C: usize, const D: usize>(key: &[u8; 16], bytes: &[u8], wide: bool) -> (u64, u64) {
    let (k0, k1) = key.split_at(8);
    let k0 = u64::from_le_bytes(k0.try_into().expect("eight bytes"));
    let k1 = u64::from_le_bytes(k1.try_into().expect("eight bytes"));
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    if wide {
        v[1] ^= 0xee;
    }
    let (words, rest) = bytes.as_chunks::<8>();
    for word in words {
        sip_word::<C>(&mut v, u64::from_le_bytes(*word));
    }
    // The last word holds what is left, and the length of the whole message
    // modulo 256 in its top byte.
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = bytes.len() as u8;
    sip_word::<C>(&mut v, u64::from_le_bytes(last));
    v[2] ^= if wide { 0xee } else { 0xff };
    for _ in 0..D {
        sip_round(&mut v);
    }
    let low = v[0] ^ v[1] ^ v[2] ^ v[3];
    if !wide {
        return (low, 0);
    }
    v[1] ^= 0xdd;
    for _ in 0..D {
        sip_round(&mut v);
    }
    (low, v[0] ^ v[1] ^ v[2] ^ v[3])
}

/// Takes in one word of the message with `C` rounds.
#[inline]
fn sip_word<const C: usize>(v: &mut [u64; 4], m: u64) {
    v[3] ^= m;
    for _ in 0..C {
        sip_round(v);
    }
    v[0] ^= m;
}

#[inline]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of the reference implementation's test vectors: the bytes 0
    /// to 15.
    const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// The message of the reference test vector `n`: the bytes 0 to `n - 1`.
    fn message(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// SipHash-2-4 with 64 bits of output for the messages of 0 to 63 bytes,
    /// from the reference implementation of SipHash (`vectors.h`,
    /// `vectors_sip64`), each the output's bytes in order.
    const SIP64: [&str; 64] = [
        "310e0edd47db6f72",
        "fd67dc93c539f874",
        "5a4fa9d909806c0d",
        "2d7efbd796666785",
        "b7877127e09427cf",
        "8da699cd64557618",
        "cee3fe586e46c9cb",
        "37d1018bf50002ab",
        "6224939a79f5f593",
        "b0e4a90bdf82009e",
        "f3b9dd94c5bb5d7a",
        "a7ad6b22462fb3f4",
        "fbe50e86bc8f1e75",
        "903d84c02756ea14",
        "eef27a8e90ca23f7",
        "e545be4961ca29a1",
        "db9bc2577fcc2a3f",
        "9447be2cf5e99a69",
        "9cd38d96f0b3c14b",
        "bd6179a71dc96dbb",
        "98eea21af25cd6be",
        "c7673b2eb0cbf2d0",
        "883ea3e395675393",
        "c8ce5ccd8c030ca8",
        "94af49f6c650adb8",
        "eab8858ade92e1bc",
        "f315bb5bb835d817",
        "adcf6b0763612e2f",
        "a5c91da7acaa4dde",
        "716595876650a2a6",
        "28ef495c53a387ad",
        "42c341d8fa92d832",
        "ce7cf2722f512771",
        "e37859f94623f3a7",
        "381205bb1ab0e012",
        "ae97a10fd434e015",
        "b4a31508beff4d31",
        "81396229f0907902",
        "4d0cf49ee5d4dcca",
        "5c73336a76d8bf9a",
        "d0a704536ba93e0e",
        "925958fcd6420cad",
        "a915c29bc8067318",
        "952b79f3bc0aa6d4",
        "f21df2e41d4535f9",
        "87577519048f53a9",
        "10a56cf5dfcd9adb",
        "eb75095ccd986cd0",
        "51a9cb9ecba312e6",
        "96afadfc2ce666c7",
        "72fe52975a4364ee",
        "5a1645b276d592a1",
        "b274cb8ebf87870a",
        "6f9bb4203de7b381",
        "eaecb2a30b22a87f",
        "9924a43cc1315724",
        "bd838d3aafbf8db7",
        "0b1a2a3265d51aea",
        "135079a3231ce660",
        "932b2846e4d70666",
        "e1915f5cb1eca46c",
        "f325965ca16d629f",
        "575ff28e60381be5",
        "724506eb4c328a95",
    ];

    /// SipHash-2-4 with 128 bits of output, from the same file
    /// (`vectors_sip128`).
    const SIP128: [&str; 64] = [
        "a3817f04ba25a8e66df67214c7550293",
        "da87c1d86b99af44347659119b22fc45",
        "8177228da4a45dc7fca38bdef60affe4",
        "9c70b60c5267a94e5f33b6b02985ed51",
        "f88164c12d9c8faf7d0f6e7c7bcd5579",
        "1368875980776f8854527a07690e9627",
        "14eeca338b208613485ea0308fd7a15e",
        "a1f1ebbed8dbc153c0b84aa61ff08239",
        "3b62a9ba6258f5610f83e264f31497b4",
        "264499060ad9baabc47f8b02bb6d71ed",
        "00110dc378146956c95447d3f3d0fbba",
        "0151c568386b6677a2b4dc6f81e5dc18",
        "d626b266905ef35882634df68532c125",
        "9869e247e9c08b10d029934fc4b952f7",
        "31fcefac66d7de9c7ec7485fe4494902",
        "5493e99933b0a8117e08ec0f97cfc3d9",
        "6ee2a4ca67b054bbfd3315bf85230577",
        "473d06e8738db89854c066c47ae47740",
        "a426e5e423bf4885294da481feaef723",
        "78017731cf65fab074d5208952512eb1",
        "9e25fc833f2290733e9344a5e83839eb",
        "568e495abe525a218a2214cd3e071d12",
        "4a29b54552d16b9a469c10528eff0aae",
        "c9d184ddd5a9f5e0cf8ce29a9abf691c",
        "2db479ae78bd50d8882a8a178a6132ad",
        "8ece5f042d5e447b5051b9eacb8d8f6f",
        "9c0b53b4b3c307e87eaee08678141f66",
        "abf248af69a6eae4bfd3eb2f129eeb94",
        "0664da1668574b88b935f3027358aef4",
        "aa4b9dc4bf337de90cd4fd3c467c6ab7",
        "ea5c7f471faf6bde2b1ad7d4686d2287",
        "2939b0183223fafc1723de4f52c43d35",
        "7c3956ca5eeafc3e363e9d556546eb68",
        "77c6077146f01c32b6b69d5f4ea9ffcf",
        "37a6986cb8847edf0925f0f1309b54de",
        "a705f0e69da9a8f907241a2e923c8cc8",
        "3dc47d1f29c448461e9e76ed904f6711",
        "0d62bf01e6fc0e1a0d3c4751c5d3692b",
        "8c03468bca7c669ee4fd5e084bbee7b5",
        "528a5bb93baf2c9c4473cce5d0d22bd9",
        "df6a301e95c95dad97ae0cc8c6913bd8",
        "801189902c857f39e73591285e70b6db",
        "e617346ac9c231bb3650ae34ccca0c5b",
        "27d93437efb721aa401821dcec5adf89",
        "89237d9ded9c5e78d8b1c9b166cc7342",
        "4a6d8091bf5e7d651189fa94a250b14c",
        "0e33f96055e7ae893ffc0e3dcf492902",
        "e61c432b720b19d18ec8d84bdc63151b",
        "f7e5aef549f782cf379055a608269b16",
        "438d030fd0b7a54fa837f2ad201a6403",
        "a590d3ee4fbf04e3247e0d27f286423f",
        "5fe2c1a172fe93c4b15cd37caef9f538",
        "2c97325cbd06b36eb2133dd08b3a017c",
        "92c814227a6bca949ff0659f002ad39e",
        "dce850110bd8328cfbd50841d6911d87",
        "67f14984c7da791248e32bb5922583da",
        "1938f2cf72d54ee97e94166fa91d2a36",
        "74481e9646ed49fe0f6224301604698e",
        "57fca5de98a9d6d8006438d0583d8a1d",
        "9fecde1cefdc1cbed4763674d9575359",
        "e3040c00eb28f15366ca73cbd872e740",
        "7697009a6a831dfecca91c5993670f7a",
        "5853542321f567a005d547a4f04759bd",
        "5150d1772f50834a503e069a973fbd7c",
    ];

    #[test]
    fn siphash_2_4_gives_the_reference_vectors() {
        for (n, expected) in SIP64.iter().enumerate() {
            let got = sip::<2, 4>(&KEY, &message(n), false).0;
            assert_eq!(
                got.to_le_bytes().to_vec(),
                hex(expected),
                "64 bits, {n} bytes"
            );
        }
        for (n, expected) in SIP128.iter().enumerate() {
            let got = siphash24_128(&KEY, &message(n));
            assert_eq!(
                got.to_le_bytes().to_vec(),
                hex(expected),
                "128 bits, {n} bytes"
            );
        }
    }

    /// The standard library's `SipHasher` is SipHash-2-4 with 64 bits of
    /// output, written apart from this one. The messages run past 255 bytes,
    /// where the length byte of the last block wraps.
    #[test]
    #[allow(deprecated)]
    fn siphash_2_4_agrees_with_the_standard_library() {
        use std::hash::Hasher;
        let k0 = u64::from_le_bytes(KEY[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(KEY[8..].try_into().unwrap());
        for n in 0..=300 {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let mut theirs = std::hash::SipHasher::new_with_keys(k0, k1);
            theirs.write(&bytes);
            assert_eq!(
                sip::<2, 4>(&KEY, &bytes, false).0,
                theirs.finish(),
                "{n} bytes"
            );
        }
    }

    /// SipHash-1-3 with 64 bits of output for the same key and messages,
    /// from the Rust standard library's own test of its SipHash-1-3
    /// (`library/coretests/tests/hash/sip.rs`, `test_siphash_1_3`). A
    /// separate implementation, checked on the reference vectors above, gives
    /// the same 64. These values are part of the on-disk contract of a
    /// directory with a routing seed.
    const SIP13: [&str; 64] = [
        "dcc40f055801acab",
        "93ca577df39bf4c9",
        "4dd4c74d029bcb82",
        "fbf7dde7b80af88b",
        "2883d388605775cf",
        "673b53492fd5f9de",
        "a7229fc5502b0dc5",
        "4011b19b987d92d3",
        "8e9a298d11959036",
        "e43d066cb38ea425",
        "7f09ff92ee85de79",
        "52c34df9c118c170",
        "a2d9b457b184a378",
        "a7ff29120c766f30",
        "345df9c011a15a60",
        "5699512a6dd820d3",
        "668b907d1add4fcc",
        "0cd8db639068f29c",
        "3ee673b49c38fc8f",
        "1c7d298de59d1ff2",
        "40e0cca6462fdcc0",
        "44f8452bfeab92b9",
        "2e8720a39b7bfe7f",
        "23c1e6da7f0e5a52",
        "8c9c3467b2ae64f4",
        "79095b702859cd45",
        "a51399cae3353e3a",
        "353bde4a4ec71da9",
        "0dd06cef02ed0bfb",
        "f4e1b14ab43cd988",
        "63e6c543d6110f54",
        "bcd1218c1fdd7023",
        "0db6a7166c7b1581",
        "bff98f7ae5b9544d",
        "3e752a1f78129f75",
        "916b18bfbea3a1ce",
        "0662a2add308f52c",
        "5730c3a32d1c10b6",
        "a1363aae9674f4b3",
        "9283107b54576b62",
        "3115e4993236d2c1",
        "44d91a3f92c17c66",
        "258813c8fe4f7065",
        "a64989c2d180f224",
        "6b87f8faed1ccac2",
        "9621049ffc4b16c2",
        "23d6b168939c6ea1",
        "fd14518b9c16fb49",
        "464c07dff843319f",
        "b386cc1224affdc6",
        "8f09520ad149af7e",
        "9a2f299d5513f31c",
        "121ff4a2dd304ac4",
        "d01ea74389e9fa36",
        "e6bcf0734cb38f31",
        "80e9a77036bf7aa2",
        "756d3c24dbc0bcb4",
        "1315b7fd52d8f823",
        "088a7da64d5f038f",
        "48f1e8b7e5d09cd8",
        "ee44a6f7bce6f4f6",
        "f237180fd89ac5ae",
        "e094664b15f6b2c3",
        "a8b3bbb76290199d",
    ];

    #[test]
    fn siphash_1_3_gives_the_standard_library_vectors() {
        for (n, expected) in SIP13.iter().enumerate() {
            let got = siphash13(&KEY, &message(n));
            assert_eq!(got.to_le_bytes().to_vec(), hex(expected), "{n} bytes");
        }
    }

    /// Every bit of the key changes the hash.
    #[test]
    fn every_bit_of_the_key_counts() {
        let bytes = b"account-1";
        let plain = (siphash13(&KEY, bytes), siphash24_128(&KEY, bytes));
        for bit in 0..128 {
            let mut key = KEY;
            key[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(siphash13(&key, bytes), plain.0, "bit {bit}");
            assert_ne!(siphash24_128(&key, bytes), plain.1, "bit {bit}");
        }
    }

    /// A seed that is not the reference key, so that its subkeys are not the
    /// vectors' values.
    const SEED: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];

    /// The subkeys, the fingerprint and where a key goes under a seed are part
    /// of the on-disk contract of a directory with a seed, as the hash itself
    /// is. These values were computed by the separate implementation.
    #[test]
    fn a_seed_gives_its_subkeys_and_fingerprint() {
        let seed = RoutingSeed::from_bytes(SEED);
        let routing = seed.routing_key();
        let derivation = seed.derivation_key();
        // Each subkey is the 128-bit hash of its label under the seed, its
        // bytes in the order the hash reads a key; the fingerprint is the low
        // 64 bits of the hash of its own label.
        assert_eq!(
            routing,
            siphash24_128(&SEED, b"zero-rs routing key").to_le_bytes()
        );
        assert_eq!(
            derivation,
            siphash24_128(&SEED, b"zero-rs derivation key").to_le_bytes()
        );
        assert_eq!(
            seed.fingerprint(),
            siphash24_128(&SEED, b"zero-rs seed fingerprint") as u64
        );
        assert_eq!(routing.to_vec(), hex("e70306e10db0cbb5ed8cefe213647fc8"));
        assert_eq!(derivation.to_vec(), hex("abda086be3e4c9ed82809394bb999aad"));
        assert_ne!(routing, derivation);
        assert_ne!(routing, SEED);
        assert_ne!(derivation, SEED);
        assert_eq!(seed.fingerprint(), 0xa040_8866_0b42_aa9d);
        assert_eq!(siphash13(&routing, b"account-1"), 0xb470_8150_6700_3220);
        assert_eq!(seed.to_bytes(), SEED);
        assert!(RoutingSeed::NONE.is_none());
        assert!(!seed.is_none());
    }

    /// The seed is a secret: what prints it shows only its fingerprint.
    #[test]
    fn a_seed_does_not_print_itself() {
        let seed = RoutingSeed::from_bytes(SEED);
        assert_eq!(
            format!("{seed:?}"),
            "RoutingSeed { fingerprint: a04088660b42aa9d }"
        );
    }

    /// Three seeds other than the reference key and [`SEED`].
    const SEEDS: [[u8; 16]; 3] = [[0x5a; 16], [0xc3; 16], *b"0123456789abcdef"];

    /// With a seed, keys found to land on one partition under the unseeded
    /// hash spread over all of them: no partition takes more than twice its
    /// even share.
    #[test]
    #[allow(deprecated)]
    fn a_seed_spreads_keys_aimed_at_one_partition() {
        const PARTITIONS: u32 = 8;
        const KEYS: usize = 100_000;
        let aimed: Vec<Vec<u8>> = (0u64..)
            .map(|i| format!("aimed-{i}").into_bytes())
            .filter(|key| partition_of(key, PARTITIONS) == 0)
            .take(KEYS)
            .collect();
        let unseeded = Partitioner::new(PARTITIONS, RoutingSeed::NONE);
        assert!(aimed.iter().all(|key| unseeded.partition_of(key) == 0));
        let even = KEYS / PARTITIONS as usize;
        for seed in SEEDS {
            let partitioner = Partitioner::new(PARTITIONS, RoutingSeed::from_bytes(seed));
            let mut count = [0usize; PARTITIONS as usize];
            for key in &aimed {
                count[partitioner.partition_of(key) as usize] += 1;
            }
            assert!(
                count.iter().all(|&c| c <= 2 * even),
                "seed {seed:02x?}: {count:?}"
            );
        }
    }

    /// With a seed, a key goes where SipHash-1-3 under the seed's routing key
    /// puts it, modulo the number of partitions: part of the on-disk contract
    /// of a directory with a seed. The pinned values were computed by the
    /// separate implementation.
    #[test]
    fn a_seed_places_keys_by_its_routing_key() {
        let seed = RoutingSeed::from_bytes(SEED);
        let routing_key = seed.routing_key();
        for partitions in [1, 2, 3, 8, 64] {
            let partitioner = Partitioner::new(partitions, seed);
            for i in 0..10_000 {
                let key = format!("key-{i}");
                let hash = siphash13(&routing_key, key.as_bytes());
                let expected = (hash % u64::from(partitions)) as PartitionId;
                assert_eq!(partitioner.partition_of(key.as_bytes()), expected, "{key}");
            }
        }
        let partitioner = Partitioner::new(64, seed);
        assert_eq!(partitioner.partition_of(b"account-1"), 32);
        assert_eq!(partitioner.partition_of(b""), 1);
        assert_eq!(partitioner.partition_of(b"key-0"), 53);
    }

    /// Without a seed, a key goes where [`hash64`] has always put it (D14).
    #[test]
    fn no_seed_places_keys_as_before() {
        for partitions in [1, 2, 3, 8, 64] {
            let partitioner = Partitioner::new(partitions, RoutingSeed::NONE);
            for i in 0..10_000 {
                let key = format!("key-{i}");
                let before = (hash64(key.as_bytes()) % u64::from(partitions)) as PartitionId;
                assert_eq!(partitioner.partition_of(key.as_bytes()), before, "{key}");
            }
        }
        // The pinned values of `hash_is_stable`, modulo 8.
        let partitioner = Partitioner::new(8, RoutingSeed::NONE);
        assert_eq!(partitioner.partition_of(b""), 6);
        assert_eq!(partitioner.partition_of(b"account-1"), 7);
    }

    /// What prints a partitioner says whether it is seeded, never its key.
    #[test]
    fn a_partitioner_does_not_print_its_key() {
        let seeded = Partitioner::new(8, RoutingSeed::from_bytes(SEED));
        assert_eq!(
            format!("{seeded:?}"),
            "Partitioner { partitions: 8, seeded: true }"
        );
        let unseeded = Partitioner::new(2, RoutingSeed::NONE);
        assert_eq!(
            format!("{unseeded:?}"),
            "Partitioner { partitions: 2, seeded: false }"
        );
    }

    /// A placement taken from a partitioner and told to a client places
    /// every key where the partitioner does, with a seed and without one.
    #[test]
    fn a_told_placement_places_keys_where_its_partitioner_does() {
        let seeded = RoutingSeed::from_bytes(SEED);
        for (seed, placement) in [
            (seeded, RoutingHash::SipHash13(seeded.routing_key())),
            (RoutingSeed::NONE, RoutingHash::Hash64),
        ] {
            for partitions in [1, 3, 8, 64] {
                let server = Partitioner::new(partitions, seed);
                assert_eq!(server.routing_hash(), placement);
                let client = Partitioner::with_routing_hash(partitions, server.routing_hash());
                assert_eq!(client, server);
                for i in 0..10_000 {
                    let key = format!("key-{i}");
                    assert_eq!(
                        client.partition_of(key.as_bytes()),
                        server.partition_of(key.as_bytes()),
                        "{key}"
                    );
                }
            }
        }
        // With the seed, its pinned values.
        let client =
            Partitioner::with_routing_hash(64, Partitioner::new(64, seeded).routing_hash());
        assert_eq!(client.partition_of(b"account-1"), 32);
        assert_eq!(client.partition_of(b"key-0"), 53);
    }

    /// A placement is told as its scheme and its key, read back from them,
    /// and printed without its key. A scheme this version does not know,
    /// or a key of another length than its scheme's, is no placement.
    #[test]
    fn a_placement_is_told_as_a_scheme_and_a_key() {
        let key = RoutingSeed::from_bytes(SEED).routing_key();
        let seeded = RoutingHash::SipHash13(key);
        assert_eq!((seeded.scheme(), seeded.key()), (1, &key[..]));
        assert_eq!(
            (RoutingHash::Hash64.scheme(), RoutingHash::Hash64.key()),
            (0, &[][..])
        );
        assert_eq!(RoutingHash::from_parts(1, &key), Some(seeded));
        assert_eq!(RoutingHash::from_parts(0, &[]), Some(RoutingHash::Hash64));
        assert_eq!(RoutingHash::from_parts(1, &key[..15]), None);
        let longer = [key.as_slice(), &[0]].concat();
        assert_eq!(RoutingHash::from_parts(1, &longer), None);
        assert_eq!(RoutingHash::from_parts(0, &key), None);
        assert_eq!(RoutingHash::from_parts(2, &key), None);
        assert_eq!(RoutingHash::from_parts(255, &[]), None);
        assert_eq!(format!("{seeded:?}"), "SipHash13(..)");
        assert_eq!(format!("{:?}", RoutingHash::Hash64), "Hash64");
    }

    #[test]
    fn hash_is_stable() {
        // These values are part of the on-disk contract.
        assert_eq!(hash64(b""), 0xefd01f60ba992926);
        assert_eq!(hash64(b"account-1"), 0x4ea96e947d43b847);
        assert_ne!(hash64(b"account-1"), hash64(b"account-2"));
    }

    #[test]
    #[allow(deprecated)]
    fn partitions_are_in_range_and_spread() {
        let mut seen = [0u32; 8];
        for i in 0..8000u32 {
            let p = partition_of(format!("key-{i}").as_bytes(), 8);
            seen[p as usize] += 1;
        }
        assert!(seen.iter().all(|&n| n > 700), "uneven spread: {seen:?}");
    }

    /// The four protocols, each with the number it puts first.
    const DOMAINS: [(IdemDomain, u8); 4] = [
        (IdemDomain::Http, 1),
        (IdemDomain::Mqtt, 2),
        (IdemDomain::Smtp, 3),
        (IdemDomain::Jmap, 4),
    ];

    /// What keys are derived from here: short values, the empty one, 31 hex
    /// digits, and values on both sides of 256 bytes and well past it.
    fn inputs() -> Vec<Vec<u8>> {
        let mut inputs: Vec<Vec<u8>> = [
            "order-42",
            "retry-1",
            "",
            "a",
            "0123456789abcdef0123456789abcde",
        ]
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
        inputs.push(vec![b'x'; 254]);
        inputs.push(vec![b'x'; 255]);
        inputs.push(vec![b'x'; 256]);
        inputs.push((0..1000u32).map(|i| i as u8).collect());
        inputs
    }

    /// 0.2.0's key for `input`: [`hash64`] of the input behind `first` for
    /// the high half, and behind `first + 1` for the low half.
    fn unseeded(first: u8, input: &[u8]) -> IdemKey {
        let behind = |byte: u8| {
            let mut prefixed = vec![byte];
            prefixed.extend_from_slice(input);
            hash64(&prefixed)
        };
        IdemKey((u128::from(behind(first)) << 64) | u128::from(behind(first + 1)))
    }

    /// The raw key that `value` is, if it is 32 hex digits.
    fn raw(value: &[u8]) -> Option<u128> {
        let text = std::str::from_utf8(value).ok()?;
        (value.len() == 32 && value.iter().all(u8::is_ascii_hexdigit))
            .then(|| u128::from_str_radix(text, 16).unwrap())
    }

    #[test]
    fn no_seed_derives_keys_as_0_2_0_did() {
        // These values are part of the on-disk contract of a directory made
        // before seeds: a command sent before an upgrade and sent again
        // after it must find its key.
        let none = IdemDeriver::NONE;
        assert!(!none.is_seeded());
        for domain in [IdemDomain::Http, IdemDomain::Mqtt, IdemDomain::Smtp] {
            assert_eq!(
                none.derive(domain, b"order-42"),
                IdemKey(0x232a_4f46_f09a_f65a_f5d6_af6a_9a95_5546),
                "{domain:?}"
            );
        }
        assert_eq!(
            none.derive(IdemDomain::Jmap, b"order-42"),
            IdemKey(0x1570_1e95_7d34_0140_e039_0c4d_b554_e487)
        );
        let made = IdemDeriver::new(RoutingSeed::NONE);
        assert!(!made.is_seeded());
        for input in inputs() {
            for deriver in [none, made] {
                for domain in [IdemDomain::Http, IdemDomain::Mqtt, IdemDomain::Smtp] {
                    assert_eq!(deriver.derive(domain, &input), unseeded(1, &input));
                }
                assert_eq!(
                    deriver.derive(IdemDomain::Jmap, &input),
                    unseeded(3, &input)
                );
            }
        }
    }

    #[test]
    fn a_seed_derives_keys_by_its_derivation_key() {
        let seed = RoutingSeed::from_bytes(SEED);
        let deriver = IdemDeriver::new(seed);
        assert!(deriver.is_seeded());
        // The protocol's number and then the input, under the derivation key.
        let key = seed.derivation_key();
        for input in inputs() {
            for (domain, number) in DOMAINS {
                let mut hashed = vec![number];
                hashed.extend_from_slice(&input);
                assert_eq!(
                    deriver.derive(domain, &input),
                    IdemKey(siphash24_128(&key, &hashed)),
                    "{domain:?}, {} bytes",
                    input.len()
                );
            }
        }
        // These values are part of the on-disk contract of a directory with
        // a seed.
        let pinned = [
            (IdemDomain::Http, 0x3400_e798_4a81_c1e7_ba7e_6b70_17a6_7ea6),
            (IdemDomain::Mqtt, 0xdc62_d1e0_1629_305a_3df7_81fb_78ba_6715),
            (IdemDomain::Smtp, 0x3a08_87d4_6615_8186_38bf_0afe_07e6_7769),
            (IdemDomain::Jmap, 0x15e3_a3e5_e5c6_3bb5_ca9c_3b92_615a_869a),
        ];
        for (domain, value) in pinned {
            assert_eq!(
                deriver.derive(domain, b"order-42"),
                IdemKey(value),
                "{domain:?}"
            );
        }
    }

    #[test]
    fn one_value_gives_four_keys_in_the_four_protocols() {
        let deriver = IdemDeriver::new(RoutingSeed::from_bytes(SEED));
        for input in inputs() {
            let keys: std::collections::HashSet<IdemKey> = DOMAINS
                .iter()
                .map(|&(domain, _)| deriver.derive(domain, &input))
                .collect();
            assert_eq!(keys.len(), 4, "{} bytes", input.len());
        }
    }

    #[test]
    fn no_derived_key_is_the_raw_key_of_a_value_in_its_set() {
        // Beside each value, the set holds the 32 hex digits of each key
        // 0.2.0 derived from it: what a client that knows 0.2.0's
        // derivation sends to meet the key another caller's value gives.
        let mut set = inputs();
        for input in inputs() {
            for first in [1, 3] {
                set.push(format!("{:032x}", unseeded(first, &input).0).into_bytes());
            }
        }
        let raws: std::collections::HashSet<u128> = set.iter().filter_map(|v| raw(v)).collect();
        assert_eq!(raws.len(), 2 * inputs().len());
        // A value of 32 hex digits is a key, not something to derive one
        // from.
        let derived = |deriver: IdemDeriver| {
            let mut keys = Vec::new();
            for value in set.iter().filter(|v| raw(v).is_none()) {
                for (domain, _) in DOMAINS {
                    keys.push(deriver.derive(domain, value).0);
                }
            }
            keys
        };
        // Without a seed they meet, so the set can tell.
        assert!(derived(IdemDeriver::NONE).iter().any(|k| raws.contains(k)));
        let seeded = derived(IdemDeriver::new(RoutingSeed::from_bytes(SEED)));
        assert_eq!(seeded.len(), 4 * inputs().len());
        let met: Vec<&u128> = seeded.iter().filter(|k| raws.contains(*k)).collect();
        assert!(met.is_empty(), "{met:x?}");
    }

    #[test]
    fn two_seeds_give_two_keys_in_every_protocol_and_place_keys_apart() {
        let mut other = SEED;
        other[15] ^= 1;
        let (a, b) = (
            RoutingSeed::from_bytes(SEED),
            RoutingSeed::from_bytes(other),
        );
        let (from_a, from_b) = (IdemDeriver::new(a), IdemDeriver::new(b));
        for input in inputs() {
            for (domain, _) in DOMAINS {
                assert_ne!(
                    from_a.derive(domain, &input),
                    from_b.derive(domain, &input),
                    "{domain:?}, {} bytes",
                    input.len()
                );
            }
        }
        let (place_a, place_b) = (Partitioner::new(8, a), Partitioner::new(8, b));
        let apart = (0..1000)
            .map(|i| format!("key-{i}"))
            .filter(|key| {
                place_a.partition_of(key.as_bytes()) != place_b.partition_of(key.as_bytes())
            })
            .count();
        // Seven in eight by chance.
        assert!(apart > 800, "{apart} of 1000 placed apart");
    }

    #[test]
    fn a_deriver_does_not_print_its_key() {
        let seeded = IdemDeriver::new(RoutingSeed::from_bytes(SEED));
        assert_eq!(format!("{seeded:?}"), "IdemDeriver { seeded: true }");
        assert_eq!(
            format!("{:?}", IdemDeriver::NONE),
            "IdemDeriver { seeded: false }"
        );
    }

    #[test]
    #[allow(deprecated)]
    fn whole_key_matches_legacy_partition_of_on_ten_thousand_keys() {
        let seed = RoutingSeed::from_bytes(SEED);
        let routing_key = seed.routing_key();
        let rule = PartitionRule::default();
        assert_eq!(rule, PartitionRule::WholeKey);
        for partitions in [1u32, 3, 8, 64] {
            let unseeded = Partitioner::new(partitions, RoutingSeed::NONE)
                .with_rule(rule)
                .unwrap();
            let seeded = Partitioner::new(partitions, seed).with_rule(rule).unwrap();
            for i in 0..10_000u32 {
                let key = format!("tenant-{}\x1Fscope-{}\x1Fitem-{i}", i % 97, i % 13);
                let bytes = key.as_bytes();
                let legacy = partition_of(bytes, partitions);
                assert_eq!(rule.partition_of(bytes, partitions), legacy, "{key}");
                assert_eq!(
                    rule.partition_of_seeded(RoutingSeed::NONE, bytes, partitions),
                    legacy,
                    "{key}"
                );
                assert_eq!(unseeded.partition_of(bytes), legacy, "{key}");

                let expected_seeded =
                    (siphash13(&routing_key, bytes) % u64::from(partitions)) as PartitionId;
                assert_eq!(
                    rule.partition_of_seeded(seed, bytes, partitions),
                    expected_seeded,
                    "{key}"
                );
                assert_eq!(seeded.partition_of(bytes), expected_seeded, "{key}");
            }
        }
    }

    #[test]
    fn prefix_rule_places_shared_placement_keys_on_one_partition() {
        let seed = RoutingSeed::from_bytes(SEED);
        for sep in [0x00u8, 0x1F, b':', 0xFF] {
            for fields in PartitionRule::MIN_FIELDS..=PartitionRule::MAX_FIELDS {
                let rule = PartitionRule::prefix(sep, fields).unwrap();
                let unseeded = Partitioner::new(64, RoutingSeed::NONE)
                    .with_rule(rule)
                    .unwrap();
                let seeded = Partitioner::new(64, seed).with_rule(rule).unwrap();
                assert_eq!(unseeded.rule(), rule);
                assert_eq!(seeded.rule(), rule);

                for group in 0..128u32 {
                    let mut prefix = Vec::new();
                    for f in 0..fields {
                        if f > 0 {
                            prefix.push(sep);
                        }
                        prefix.extend_from_slice(format!("g{group}-f{f}").as_bytes());
                    }
                    let expected_u = rule.partition_of(&prefix, 64);
                    let expected_s = rule.partition_of_seeded(seed, &prefix, 64);
                    assert_eq!(rule.placement_key(&prefix).unwrap(), prefix.as_slice());

                    for suffix in [
                        b"".as_slice(),
                        b"a",
                        b"longer-record-identifier-42",
                        &[sep, b'x', sep, b'y'],
                    ] {
                        let mut full = prefix.clone();
                        full.push(sep);
                        full.extend_from_slice(suffix);
                        assert_eq!(rule.placement_key(&full).unwrap(), prefix.as_slice());
                        assert_eq!(rule.partition_of(&full, 64), expected_u);
                        assert_eq!(unseeded.partition_of(&full), expected_u);
                        assert_eq!(rule.partition_of_seeded(seed, &full, 64), expected_s);
                        assert_eq!(seeded.partition_of(&full), expected_s);
                    }
                }

                // Fewer separators than `fields`: whole key is its own placement key.
                let mut short = Vec::new();
                for f in 0..fields {
                    if f > 0 {
                        short.push(sep);
                    }
                    short.extend_from_slice(b"only");
                }
                assert_eq!(rule.placement_key(&short).unwrap(), short.as_slice());
                assert_eq!(
                    rule.partition_of(&short, 64),
                    PartitionRule::WholeKey.partition_of(&short, 64)
                );
            }
        }
    }

    #[test]
    fn prefix_rule_validation_and_placement_key_bounds() {
        for bad in [0u8, 5, 6, 128, 255] {
            assert_eq!(
                PartitionRule::prefix(0x1F, bad),
                Err(PlacementKeyError::InvalidFields(bad))
            );
            let raw = PartitionRule::Prefix {
                separator: 0x1F,
                fields: bad,
            };
            assert!(!raw.is_valid());
            assert_eq!(
                raw.placement_key(b"a\x1Fb"),
                Err(PlacementKeyError::InvalidFields(bad))
            );
            assert_eq!(
                Partitioner::new(4, RoutingSeed::NONE).with_rule(raw),
                Err(PlacementKeyError::InvalidFields(bad))
            );
            assert_eq!(
                raw.to_wire_bytes(),
                Err(PlacementKeyError::InvalidFields(bad))
            );
            assert_eq!(PartitionRule::from_wire_parts(1, &[0x1F, bad]), None);
        }

        let f1 = PartitionRule::prefix(0x1F, 1).unwrap();
        assert_eq!(f1.placement_key(b""), Err(PlacementKeyError::Empty));
        assert_eq!(f1.placement_key(b"\x1Frest"), Err(PlacementKeyError::Empty));
        assert_eq!(f1.placement_key(b"\x1F"), Err(PlacementKeyError::Empty));

        let exact = vec![b'a'; PartitionRule::MAX_PLACEMENT_KEY_LEN];
        assert_eq!(f1.placement_key(&exact).unwrap(), exact.as_slice());

        let mut exact_with_rest = exact.clone();
        exact_with_rest.push(0x1F);
        exact_with_rest.extend_from_slice(&[b'z'; 512]);
        assert_eq!(
            f1.placement_key(&exact_with_rest).unwrap(),
            exact.as_slice()
        );

        let too_long = vec![b'a'; PartitionRule::MAX_PLACEMENT_KEY_LEN + 1];
        assert_eq!(f1.placement_key(&too_long), Err(PlacementKeyError::TooLong));

        let mut too_long_with_sep = too_long.clone();
        too_long_with_sep.push(0x1F);
        too_long_with_sep.extend_from_slice(b"tail");
        assert_eq!(
            f1.placement_key(&too_long_with_sep),
            Err(PlacementKeyError::TooLong)
        );

        let f2 = PartitionRule::prefix(0x1F, 2).unwrap();
        assert_eq!(f2.placement_key(b""), Err(PlacementKeyError::Empty));
        assert_eq!(f2.placement_key(b"\x1F").unwrap(), b"\x1F");
        assert_eq!(f2.placement_key(b"acme\x1F\x1Fitem").unwrap(), b"acme\x1F");

        // Second separator at index 255 fits (255 bytes); at index 256 is refused.
        let mut f2_exact = b"acme\x1F".to_vec();
        f2_exact.extend_from_slice(&[b's'; PartitionRule::MAX_PLACEMENT_KEY_LEN - 5]);
        let expected_f2 = f2_exact.clone();
        f2_exact.push(0x1F);
        f2_exact.extend_from_slice(b"tail");
        assert_eq!(f2.placement_key(&f2_exact).unwrap(), expected_f2.as_slice());

        let mut f2_over = b"acme\x1F".to_vec();
        f2_over.extend_from_slice(&[b's'; PartitionRule::MAX_PLACEMENT_KEY_LEN - 4]);
        f2_over.push(0x1F);
        f2_over.extend_from_slice(b"tail");
        assert_eq!(f2.placement_key(&f2_over), Err(PlacementKeyError::TooLong));

        // WholeKey leaves existing empty and >255-byte keys untouched.
        assert_eq!(PartitionRule::WholeKey.placement_key(b"").unwrap(), b"");
        assert_eq!(
            PartitionRule::WholeKey.placement_key(&too_long).unwrap(),
            too_long.as_slice()
        );
    }

    #[test]
    fn partition_rule_wire_encoding_and_display() {
        let (buf, len) = PartitionRule::WholeKey.to_wire_bytes().unwrap();
        assert_eq!(&buf[..len], &[0]);
        assert_eq!(
            PartitionRule::from_wire_parts(buf[0], &buf[1..len]),
            Some(PartitionRule::WholeKey)
        );
        assert_eq!(PartitionRule::WholeKey.to_string(), "whole-key");

        let rule = PartitionRule::prefix(0x1F, 2).unwrap();
        let (buf, len) = rule.to_wire_bytes().unwrap();
        assert_eq!(&buf[..len], &[1, 0x1F, 2]);
        assert_eq!(
            PartitionRule::from_wire_parts(buf[0], &buf[1..len]),
            Some(rule)
        );
        assert_eq!(rule.to_string(), "prefix 0x1f 2");

        // Malformed wire encodings.
        assert_eq!(PartitionRule::from_wire_parts(0, &[0]), None);
        assert_eq!(PartitionRule::from_wire_parts(1, &[]), None);
        assert_eq!(PartitionRule::from_wire_parts(1, &[0x1F]), None);
        assert_eq!(PartitionRule::from_wire_parts(1, &[0x1F, 2, 0]), None);
        assert_eq!(PartitionRule::from_wire_parts(2, &[]), None);
        assert_eq!(PartitionRule::from_wire_parts(255, &[0x1F, 1]), None);

        // Debug on Partitioner with Prefix does not print its routing key.
        let p = Partitioner::new(8, RoutingSeed::from_bytes(SEED))
            .with_rule(rule)
            .unwrap();
        assert_eq!(
            format!("{p:?}"),
            "Partitioner { partitions: 8, seeded: true, rule: Prefix { separator: 31, fields: 2 } }"
        );
    }

    struct ExceptionRouterApp {
        override_key: &'static [u8],
        target: PartitionId,
    }

    impl crate::App for ExceptionRouterApp {
        type Command = ();
        type Query = ();
        type Fact = ();
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) -> Self::State {}
        fn decide(
            &self,
            _state: &Self::State,
            _command: &Self::Command,
            _ctx: &crate::DecideCtx<'_>,
            _facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            Ok(())
        }
        fn apply(
            &self,
            _state: &mut Self::State,
            _fact: &Self::Fact,
            _ctx: &mut crate::ApplyCtx<'_>,
        ) {
        }
        fn query(
            &self,
            _state: &Self::State,
            _query: &Self::Query,
            _ctx: &crate::QueryCtx<'_>,
        ) -> Self::Answer {
        }
        fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
            (placement_key == self.override_key).then_some(self.target)
        }
        fn encode_fact(&self, _fact: &Self::Fact, _ctx: &crate::CodecCtx<'_>, _out: &mut Vec<u8>) {}
        fn decode_fact(
            &self,
            _bytes: &[u8],
            _ctx: &crate::CodecCtx<'_>,
        ) -> Result<crate::DecodeOutcome<Self::Fact>, crate::CodecError> {
            Ok(crate::DecodeOutcome::Value(()))
        }
        fn encode_reply(
            &self,
            _reply: &Self::Reply,
            _ctx: &crate::CodecCtx<'_>,
            _out: &mut Vec<u8>,
        ) {
        }
        fn decode_reply(
            &self,
            _bytes: &[u8],
            _ctx: &crate::CodecCtx<'_>,
        ) -> Result<crate::DecodeOutcome<Self::Reply>, crate::CodecError> {
            Ok(crate::DecodeOutcome::Value(()))
        }
    }

    #[test]
    fn route_for_applies_valid_override_and_falls_back_otherwise() {
        let rule = PartitionRule::prefix(0x1F, 2).unwrap();
        let partitioner = Partitioner::new(8, RoutingSeed::from_bytes(SEED))
            .with_rule(rule)
            .unwrap();
        let key = b"acme\x1Froom-1\x1Fmessages";
        let default_part = partitioner.partition_of(key);
        let moved_part = (default_part + 3) % 8;

        // Valid exception matches extracted placement prefix across sub-keys.
        let app = ExceptionRouterApp {
            override_key: b"acme\x1Froom-1",
            target: moved_part,
        };
        assert_eq!(partitioner.route_for(&app, key), Ok(moved_part));
        assert_eq!(
            route_partition(&app, &partitioner, b"acme\x1Froom-1\x1Fpresence"),
            Ok(moved_part)
        );

        // Non-matching placement key falls back to the default hash.
        let other = b"acme\x1Froom-2\x1Fmessages";
        assert_eq!(
            route_partition(&app, &partitioner, other),
            Ok(partitioner.partition_of(other))
        );

        // Out-of-range overrides fall back to the default hash.
        let oob = ExceptionRouterApp {
            override_key: b"acme\x1Froom-1",
            target: 8,
        };
        assert_eq!(partitioner.route_for(&oob, key), Ok(default_part));
        assert_eq!(
            partitioner.route_with(key, |_| Some(u32::MAX)),
            Ok(default_part)
        );

        // Invalid prefix keys (empty or over MAX_PLACEMENT_KEY_LEN) fail before
        // invoking the router closure.
        let mut called = false;
        assert_eq!(
            partitioner.route_with(b"", |_| {
                called = true;
                Some(0)
            }),
            Err(PlacementKeyError::Empty)
        );
        let too_long = vec![b'a'; PartitionRule::MAX_PLACEMENT_KEY_LEN + 1];
        assert_eq!(
            partitioner.route_with(&too_long, |_| {
                called = true;
                Some(0)
            }),
            Err(PlacementKeyError::TooLong)
        );
        assert!(!called);
    }
}
