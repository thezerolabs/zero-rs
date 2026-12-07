//! Hash-chained immutable partition record archive.
//!
//! Each partition replica archives every committed record (`Lsn`, `Timestamp`,
//! and raw `RecordView` payload bytes) independently using a deterministic
//! size- and record-timestamp-based [`CutPolicy`]. Because per-log batch
//! headers and wall-clock times are omitted, every replica writes byte-identical
//! `.zra` segments and identical SHA-256 chain heads.
//!
//! All disk access flows through [`zr_io::Dir`] and [`zr_io::File`], so the
//! same code runs against real directories and [`zr_io::SimDisk`].
//!
//! ```
//! use zero_rs_archive::{Archive, ArchiveConfig, CutPolicy, MemSecondCopy};
//! use zr_core::{Lsn, Timestamp};
//! use zr_io::{SimClock, SimDisk};
//!
//! let disk = SimDisk::new(1, SimClock::new(0));
//! let cfg = ArchiveConfig::new(
//!     0,
//!     1,
//!     CutPolicy { max_segment_bytes: 200, max_segment_age_ns: 0 },
//!     1024 * 1024,
//! );
//! let mut archive = Archive::open(disk.dir("p0"), cfg).unwrap();
//! archive.append(Lsn(1), Timestamp(10), b"record-one").unwrap();
//! archive.flush_segment().unwrap();
//!
//! let remote = MemSecondCopy::new();
//! archive.copy_and_verify(Lsn(1), &remote).unwrap();
//! archive.evict_local(Lsn(1)).unwrap();
//! assert!(archive.is_whole());
//! assert!(archive.verify_archive(Some(&remote)).is_ok());
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod archive;
mod error;
mod format;
mod quota;
mod remote;

pub use archive::{
    Archive, ArchiveConfig, ArchiveHead, DamageKind, DamageSpan, HeadComparison, VerifyReport,
    compare_heads,
};
pub use error::ArchiveError;
pub use format::{
    ArchivedRecord, CutPolicy, DEFAULT_MAX_SEGMENT_AGE_NS, DEFAULT_MAX_SEGMENT_BYTES, Digest,
    FLAG_LOCAL, FLAG_VERIFIED_REMOTE, GENESIS_DIGEST, GapSpan, MANIFEST_FILE, MANIFEST_GAP_LEN,
    MANIFEST_HEADER_LEN, MANIFEST_MAGIC, MANIFEST_SEGMENT_LEN, MANIFEST_TMP, MANIFEST_TRAILER_LEN,
    MANIFEST_VERSION, MAX_MANIFEST_BYTES, MAX_MANIFEST_GAPS, MAX_MANIFEST_SEGMENTS,
    MAX_RECORD_BYTES, MIN_SEGMENT_LEN, Manifest, PART_EXT, RECORD_HEADER_LEN, SEGMENT_EXT,
    SEGMENT_HEADER_LEN, SEGMENT_MAGIC, SEGMENT_OVERHEAD_LEN, SEGMENT_PREFIX, SEGMENT_TRAILER_LEN,
    SEGMENT_TRAILER_MAGIC, SEGMENT_VERSION, STREAM_READ_BUF_LEN, SegmentHeader, SegmentMeta,
    SegmentTrailer, VerifiedSegment, decode_manifest, decode_segment_header,
    decode_segment_trailer, encode_manifest, encode_record_header, encode_segment_header,
    encode_segment_trailer, hex_digest, part_file_name, read_segment_records_from_bytes,
    read_segment_records_from_file, segment_file_name, verify_segment_bytes, verify_segment_file,
};
pub use quota::{ArchiveHealth, ArchiveQuota, DEGRADED_PERCENT, FULL_PERCENT};
pub use remote::{MemSecondCopy, SecondCopy, SecondCopyKey};
