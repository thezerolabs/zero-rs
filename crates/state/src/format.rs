//! The format of a partition's store on disk: its version, the settings fixed when the store is
//! formatted, a file's id by its place, and the errors of reading bytes that may be damaged.
//!
//! All numbers are little-endian. Every decoder here and in the modules beside it reads bytes
//! as untrusted: it never panics, never reads outside its input, never accepts bytes whose
//! checksum fails, and accepts only the one encoding it would write itself, so that decoding and
//! encoding again gives the same bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The version of the format, written in every block, footer and payload of the store.
pub const FORMAT_VERSION: u32 = 1;

/// The block size a store is formatted with unless told otherwise: 16 KiB.
pub const BLOCK_SIZE_DEFAULT: u32 = 16 * 1024;

/// The smallest block size a store may be formatted with.
pub const BLOCK_SIZE_MIN: u32 = 4096;

/// The largest block size a store may be formatted with. Offsets inside a block are 16 bits.
pub const BLOCK_SIZE_MAX: u32 = 1 << 16;

/// The longest key the store holds, in bytes, its table's two bytes included.
pub const KEY_MAX: usize = 2048;

/// The most bits a key a table's filters may be declared with.
pub const FILTER_BITS_MAX: u8 = 20;

/// The bits a key added to a table's filters in a file above the last level.
pub const UPPER_LEVEL_BITS: u8 = 6;

/// The kind byte of a table of records.
pub const KIND_RECORDS: u8 = 0;

/// The most numbers a key of a table of counters holds; the kind byte of such a table is the
/// count, 1 to this.
pub const COUNTER_LANES_MAX: u8 = 4;

/// The bits of a file's id that hold the boundary's number.
pub const BOUNDARY_BITS: u32 = 44;

/// The bits of a file's id that hold the job's index at its boundary.
pub const JOB_BITS: u32 = 8;

/// The bits of a file's id that hold the file's index among its job's written files.
pub const INDEX_BITS: u32 = 12;

/// The greatest boundary number a file's id holds.
pub const BOUNDARY_MAX: u64 = (1 << BOUNDARY_BITS) - 1;

/// The greatest job index a file's id holds: the flush is 0, pieces 1 to 255.
pub const JOB_MAX: u32 = (1 << JOB_BITS) - 1;

/// The greatest file index a file's id holds.
pub const INDEX_MAX: u32 = (1 << INDEX_BITS) - 1;

/// What is wrong with bytes read back, or with a value given to the format.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// Bytes that do not read as what they should be: short, with a wrong magic, kind or
    /// version byte, a checksum that fails, a field out of order, or padding that is not zero.
    Damaged {
        /// What was being read.
        what: &'static str,
        /// The check that failed.
        why: &'static str,
    },
    /// A block whose header names another file or another place than the one it was read
    /// from: a good block in the wrong place.
    Misplaced {
        /// The file the block was read from.
        file: u64,
        /// The block's place in that file.
        slot: u32,
        /// The file its header names.
        found_file: u64,
        /// The place its header names.
        found_slot: u32,
    },
    /// A format version this code does not read.
    Version {
        /// What was being read.
        what: &'static str,
        /// The version found.
        found: u32,
    },
    /// A value past a limit of the format.
    OutOfRange {
        /// What the value is.
        what: &'static str,
        /// The value.
        value: u64,
        /// The least it may be.
        least: u64,
        /// The most it may be.
        most: u64,
    },
    /// A setting that differs from the one recorded when the store was formatted.
    SettingsDiffer {
        /// The setting.
        field: String,
        /// Its recorded value.
        recorded: String,
        /// Its value now.
        configured: String,
    },
    /// Keys given to a writer out of order, or a key or value it cannot hold.
    Refused {
        /// What was refused.
        what: &'static str,
        /// Why.
        why: &'static str,
    },
    /// A parity group with more damaged blocks than its parity rebuilds.
    Unrepairable {
        /// The file.
        file: u64,
        /// The group.
        group: u32,
        /// The damaged blocks of the group, by place.
        damaged: Vec<u32>,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::Damaged { what, why } => write!(f, "{what} is damaged: {why}"),
            FormatError::Misplaced {
                file,
                slot,
                found_file,
                found_slot,
            } => write!(
                f,
                "block {slot} of file {file:016x} holds block {found_slot} of file \
                 {found_file:016x}"
            ),
            FormatError::Version { what, found } => write!(
                f,
                "{what} has format version {found}; this code reads version {FORMAT_VERSION}"
            ),
            FormatError::OutOfRange {
                what,
                value,
                least,
                most,
            } => write!(f, "the {what} {value} is outside {least} to {most}"),
            FormatError::SettingsDiffer {
                field,
                recorded,
                configured,
            } => write!(
                f,
                "the setting {field} is {configured}, but the store was formatted with {recorded}"
            ),
            FormatError::Refused { what, why } => write!(f, "{what} refused: {why}"),
            FormatError::Unrepairable {
                file,
                group,
                damaged,
            } => write!(
                f,
                "file {file:016x} has {} damaged blocks in parity group {group} ({damaged:?}), \
                 more than its parity rebuilds",
                damaged.len()
            ),
        }
    }
}

impl std::error::Error for FormatError {}

/// The table a key belongs to: its first two bytes, big-endian, so that keys sort by table.
/// `None` for a key shorter than two bytes.
pub fn table_of(key: &[u8]) -> Option<u16> {
    match key {
        [a, b, ..] => Some(u16::from_be_bytes([*a, *b])),
        _ => None,
    }
}

/// A file's id: its place, the same on every replica and known before the file exists.
///
/// It packs the boundary's number b (44 bits, counted from 1), the job's index j among those
/// chosen at b (8 bits: the flush is 0, pieces from 1) and the file's index i among the files
/// that job writes (12 bits) as `b << 20 | j << 12 | i`. No id has b = 0, so a field that names
/// a boundary reads 0 as "none".
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(u64);

impl FileId {
    /// The id of file `index` of job `job` chosen at boundary `boundary`, or the limit it
    /// passes.
    pub fn new(boundary: u64, job: u32, index: u32) -> Result<FileId, FormatError> {
        if !(1..=BOUNDARY_MAX).contains(&boundary) {
            return Err(FormatError::OutOfRange {
                what: "boundary",
                value: boundary,
                least: 1,
                most: BOUNDARY_MAX,
            });
        }
        if job > JOB_MAX {
            return Err(FormatError::OutOfRange {
                what: "job",
                value: job.into(),
                least: 0,
                most: JOB_MAX.into(),
            });
        }
        if index > INDEX_MAX {
            return Err(FormatError::OutOfRange {
                what: "file index",
                value: index.into(),
                least: 0,
                most: INDEX_MAX.into(),
            });
        }
        Ok(FileId(
            (boundary << (JOB_BITS + INDEX_BITS))
                | (u64::from(job) << INDEX_BITS)
                | u64::from(index),
        ))
    }

    /// The id packed in `raw`, or why it is none.
    pub fn from_u64(raw: u64) -> Result<FileId, FormatError> {
        if raw >> (JOB_BITS + INDEX_BITS) == 0 {
            return Err(FormatError::OutOfRange {
                what: "boundary",
                value: 0,
                least: 1,
                most: BOUNDARY_MAX,
            });
        }
        Ok(FileId(raw))
    }

    /// The packed value.
    pub fn get(self) -> u64 {
        self.0
    }

    /// The boundary at which its job was chosen, from 1.
    pub fn boundary(self) -> u64 {
        self.0 >> (JOB_BITS + INDEX_BITS)
    }

    /// The job's index at its boundary: 0 for the flush, from 1 for pieces.
    pub fn job(self) -> u32 {
        (self.0 >> INDEX_BITS) as u32 & JOB_MAX
    }

    /// The file's index among its job's written files.
    pub fn index(self) -> u32 {
        self.0 as u32 & INDEX_MAX
    }

    /// The file's name in its store's directory: 16 hex digits and `.run`.
    pub fn file_name(self) -> String {
        format!("{:016x}.run", self.0)
    }

    /// The name the file is written under before it is checked and renamed.
    pub fn temp_name(self) -> String {
        format!("{:016x}.tmp", self.0)
    }

    /// The id a run's file name gives, or `None` for any other name.
    pub fn parse_file_name(name: &str) -> Option<FileId> {
        let digits = name.strip_suffix(".run")?;
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        FileId::from_u64(u64::from_str_radix(digits, 16).ok()?).ok()
    }
}

impl fmt::Debug for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FileId({}.{}.{})",
            self.0 >> 20,
            (self.0 >> 12) & 0xff,
            self.0 & 0xfff
        )
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// The parity a store's files carry, fixed at format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Parity {
    /// One parity block for each fifteen others, their XOR: one damaged block a group is
    /// rebuilt. 1/15 more bytes.
    OneInSixteen,
    /// Two parity blocks for each fourteen others, P and Q as RAID 6 computes them: two damaged
    /// blocks a group are rebuilt. 1/7 more bytes. For a node with one device.
    FourteenPlusTwo,
}

impl Parity {
    /// Its byte in the recorded settings and in a footer.
    pub fn byte(self) -> u8 {
        match self {
            Parity::OneInSixteen => 1,
            Parity::FourteenPlusTwo => 2,
        }
    }

    /// The parity a byte names.
    pub fn from_byte(byte: u8) -> Option<Parity> {
        match byte {
            1 => Some(Parity::OneInSixteen),
            2 => Some(Parity::FourteenPlusTwo),
            _ => None,
        }
    }

    /// The parity blocks of a group.
    pub fn parity_blocks(self) -> u32 {
        match self {
            Parity::OneInSixteen => 1,
            Parity::FourteenPlusTwo => 2,
        }
    }

    /// The most blocks of content a file may have: whole groups of [`PARITY_GROUP`] blocks
    /// below 2^32 places, less their parity.
    pub fn content_max(self) -> u32 {
        u32::MAX / PARITY_GROUP * (PARITY_GROUP - self.parity_blocks())
    }
}

/// The blocks of a parity group, its parity included.
pub const PARITY_GROUP: u32 = 16;

impl fmt::Display for Parity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Parity::OneInSixteen => "15+1",
            Parity::FourteenPlusTwo => "14+2",
        })
    }
}

/// A table's settings fixed when it is first recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableSettings {
    /// Its id: the first two bytes of its keys, big-endian.
    pub id: u16,
    /// The bits a key of its filters in a file of the last level, 0 to 20; 0 is no filter.
    pub bits: u8,
    /// What it holds: [`KIND_RECORDS`], or a table of counters with this many numbers a key.
    pub kind: u8,
    /// Whether its data is only ever appended, under keys spread out.
    pub appended: bool,
}

impl TableSettings {
    /// A table of records with 10 bits a key.
    pub fn records(id: u16) -> TableSettings {
        TableSettings {
            id,
            bits: 10,
            kind: KIND_RECORDS,
            appended: false,
        }
    }
}

/// The settings that shape a store's files, fixed when it is formatted and recorded in every
/// checkpoint's seal. A replica never runs with settings that differ from the recorded ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The size of every block of every file, a power of two from 4 KiB to 64 KiB.
    pub block_size: u32,
    /// The logical bytes of a table in memory at which it is flushed.
    pub table_bytes: u64,
    /// The records between two checkpoints.
    pub snapshot_every: u64,
    /// The ratio of the sizes of two levels, from 2.
    pub tier_ratio: u8,
    /// The most bytes one piece of a merge reads.
    pub piece_bytes: u64,
    /// The parity of every file.
    pub parity: Parity,
    /// The version of the merge rule.
    pub rule_version: u32,
    /// The tables, in the order of their ids, each once.
    pub tables: Vec<TableSettings>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            block_size: BLOCK_SIZE_DEFAULT,
            table_bytes: 64 << 20,
            snapshot_every: 100_000,
            tier_ratio: 6,
            piece_bytes: 256 << 20,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        }
    }
}

impl Settings {
    /// The settings of table `id`.
    pub fn table(&self, id: u16) -> Option<&TableSettings> {
        self.tables
            .binary_search_by_key(&id, |t| t.id)
            .ok()
            .map(|i| &self.tables[i])
    }

    /// Whether every setting is within the format's limits, or the first that is not.
    pub fn validate(&self) -> Result<(), FormatError> {
        check_block_size(self.block_size)?;
        let at_least = |what, value: u64, least: u64, most: u64| {
            if (least..=most).contains(&value) {
                Ok(())
            } else {
                Err(FormatError::OutOfRange {
                    what,
                    value,
                    least,
                    most,
                })
            }
        };
        at_least("table bytes", self.table_bytes, 1, u64::MAX)?;
        at_least("snapshot every", self.snapshot_every, 1, u64::MAX)?;
        at_least(
            "tier ratio",
            self.tier_ratio.into(),
            2,
            TIER_RATIO_MAX.into(),
        )?;
        at_least(
            "piece bytes",
            self.piece_bytes,
            self.block_size.into(),
            u64::MAX,
        )?;
        at_least(
            "merge rule version",
            self.rule_version.into(),
            1,
            u32::MAX.into(),
        )?;
        for table in &self.tables {
            at_least("bits a key", table.bits.into(), 0, FILTER_BITS_MAX.into())?;
            at_least("kind", table.kind.into(), 0, COUNTER_LANES_MAX.into())?;
        }
        if self.tables.len() > usize::from(u16::MAX)
            || self.tables.windows(2).any(|w| w[0].id >= w[1].id)
        {
            return Err(FormatError::Refused {
                what: "settings",
                why: "the table order: ids must ascend, each once",
            });
        }
        Ok(())
    }

    /// Appends the settings' bytes to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.block_size.to_le_bytes());
        out.extend_from_slice(&self.table_bytes.to_le_bytes());
        out.extend_from_slice(&self.snapshot_every.to_le_bytes());
        out.extend_from_slice(&self.piece_bytes.to_le_bytes());
        out.push(self.tier_ratio);
        out.push(self.parity.byte());
        out.extend_from_slice(&self.rule_version.to_le_bytes());
        out.extend_from_slice(&(self.tables.len() as u16).to_le_bytes());
        for t in &self.tables {
            out.extend_from_slice(&t.id.to_le_bytes());
            out.push(t.bits);
            out.push(t.kind);
            out.push(u8::from(t.appended));
        }
    }

    /// The settings at the start of `bytes`, and the bytes they take.
    pub fn decode(bytes: &[u8]) -> Result<(Settings, usize), FormatError> {
        let what = "the recorded settings";
        let mut r = Reader::new(bytes, what);
        let found = r.u32()?;
        if found != FORMAT_VERSION {
            return Err(FormatError::Version { what, found });
        }
        let block_size = r.u32()?;
        let table_bytes = r.u64()?;
        let snapshot_every = r.u64()?;
        let piece_bytes = r.u64()?;
        let tier_ratio = r.u8()?;
        let parity = Parity::from_byte(r.u8()?)
            .ok_or_else(|| r.damaged("its parity is not one the format names"))?;
        let rule_version = r.u32()?;
        let count = r.u16()?;
        let count = r.count(count.into(), 5)?;
        let mut tables = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.u16()?;
            let bits = r.u8()?;
            let kind = r.u8()?;
            let flags = r.u8()?;
            if flags > 1 {
                return Err(r.damaged("a table's flags are not the format's"));
            }
            tables.push(TableSettings {
                id,
                bits,
                kind,
                appended: flags == 1,
            });
        }
        let settings = Settings {
            block_size,
            table_bytes,
            snapshot_every,
            tier_ratio,
            piece_bytes,
            parity,
            rule_version,
            tables,
        };
        settings.validate()?;
        Ok((settings, r.at()))
    }

    /// Compares these settings, the recorded ones, with `configured`, field by field, and
    /// names the first that differs. A table recorded and not configured differs, and so does
    /// one configured and not recorded: whether a table may be added is the caller's rule.
    pub fn compare(&self, configured: &Settings) -> Result<(), FormatError> {
        self.compare_with(configured, false)
    }

    /// Compares these recorded settings with `configured`, allowing tables present in
    /// `configured` and absent from `self` while still rejecting removed or changed tables and
    /// any store-wide setting difference.
    pub fn compare_allowing_added_tables(&self, configured: &Settings) -> Result<(), FormatError> {
        self.compare_with(configured, true)
    }

    fn compare_with(
        &self,
        configured: &Settings,
        allow_added_tables: bool,
    ) -> Result<(), FormatError> {
        fn differ<T: PartialEq + fmt::Display>(
            field: &dyn fmt::Display,
            recorded: T,
            configured: T,
        ) -> Result<(), FormatError> {
            if recorded == configured {
                return Ok(());
            }
            Err(FormatError::SettingsDiffer {
                field: field.to_string(),
                recorded: recorded.to_string(),
                configured: configured.to_string(),
            })
        }
        let c = configured;
        differ(&"block size", self.block_size, c.block_size)?;
        differ(&"table bytes", self.table_bytes, c.table_bytes)?;
        differ(&"snapshot every", self.snapshot_every, c.snapshot_every)?;
        differ(&"tier ratio", self.tier_ratio, c.tier_ratio)?;
        differ(&"piece bytes", self.piece_bytes, c.piece_bytes)?;
        differ(&"parity", self.parity, c.parity)?;
        differ(&"merge rule version", self.rule_version, c.rule_version)?;
        let recorded: BTreeMap<u16, &TableSettings> =
            self.tables.iter().map(|t| (t.id, t)).collect();
        let now: BTreeMap<u16, &TableSettings> = c.tables.iter().map(|t| (t.id, t)).collect();
        let ids: BTreeSet<u16> = recorded.keys().chain(now.keys()).copied().collect();
        for id in ids {
            match (recorded.get(&id), now.get(&id)) {
                (Some(r), Some(n)) => {
                    differ(&format_args!("table {id} bits a key"), r.bits, n.bits)?;
                    differ(&format_args!("table {id} kind"), r.kind, n.kind)?;
                    differ(&format_args!("table {id} appended"), r.appended, n.appended)?;
                }
                (None, Some(_)) if allow_added_tables => {}
                (r, _) => {
                    let side = |s: bool| if s { "present" } else { "absent" };
                    differ(
                        &format_args!("table {id}"),
                        side(r.is_some()),
                        side(r.is_none()),
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// The greatest ratio of the sizes of two levels.
pub const TIER_RATIO_MAX: u8 = 64;

/// Whether `size` is a block size the format allows.
pub fn check_block_size(size: u32) -> Result<(), FormatError> {
    if !(BLOCK_SIZE_MIN..=BLOCK_SIZE_MAX).contains(&size) {
        return Err(FormatError::OutOfRange {
            what: "block size",
            value: size.into(),
            least: BLOCK_SIZE_MIN.into(),
            most: BLOCK_SIZE_MAX.into(),
        });
    }
    if !size.is_power_of_two() {
        return Err(FormatError::Refused {
            what: "block size",
            why: "it is not a power of two",
        });
    }
    Ok(())
}

/// A reader of untrusted bytes that refuses to read past their end.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8], what: &'static str) -> Reader<'a> {
        Reader { bytes, at: 0, what }
    }

    pub(crate) fn damaged(&self, why: &'static str) -> FormatError {
        FormatError::Damaged {
            what: self.what,
            why,
        }
    }

    pub(crate) fn at(&self) -> usize {
        self.at
    }

    pub(crate) fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        if n > self.left() {
            return Err(self.damaged("it ends early"));
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A count of items that each take at least `each` bytes, refused when the bytes left
    /// cannot hold that many, so that a damaged count never makes a reader allocate.
    pub(crate) fn count(&mut self, raw: u64, each: usize) -> Result<usize, FormatError> {
        let room = (self.left() / each.max(1)) as u64;
        if raw > room {
            return Err(self.damaged("a count is larger than its bytes can hold"));
        }
        Ok(raw as usize)
    }

    /// A key: a 16-bit length and its bytes, at most [`KEY_MAX`].
    pub(crate) fn key(&mut self) -> Result<&'a [u8], FormatError> {
        let n = self.u16()? as usize;
        if n > KEY_MAX {
            return Err(self.damaged("a key is longer than the format allows"));
        }
        self.take(n)
    }

    /// Refuses bytes left over.
    pub(crate) fn done(&self) -> Result<(), FormatError> {
        if self.left() != 0 {
            return Err(self.damaged("bytes follow its end"));
        }
        Ok(())
    }
}

/// Appends a key with its 16-bit length.
pub(crate) fn put_key(out: &mut Vec<u8>, key: &[u8]) {
    out.extend_from_slice(&(key.len() as u16).to_le_bytes());
    out.extend_from_slice(key);
}
