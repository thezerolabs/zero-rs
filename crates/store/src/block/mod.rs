//! Block-addressed batch store seam placing `zr_wal::segments` format-4 segment
//! bytes directly at logical block addresses on a whole device or backing file.
//!
//! `BlockStore` (`ZRBLK` / `ZRSTAB`) and [`NvmeBlockDevice`] are standalone
//! library building blocks for embedders and `zr-bench store-write`; `Runtime`
//! and `Server` replica directories currently select `StoreKind::BatchFiles`
//! and `StoreKind::Segments` rather than raw block devices.
//!
//! # On-disk layout
//!
//! All addresses count logical write units of `unit_bytes` (a power of two from
//! 4 KiB to 64 KiB):
//!
//! * **LBA 0**: superblock copy A (1 unit, magic `ZRBLK\0\0\0`, version 1,
//!   header and full-unit CRC-32C, duplicated generation trailer).
//! * **LBA 1**: superblock copy B (1 unit, mirrored twin of copy A).
//! * **LBA `2 .. 2 + table_units`**: segment table copy A (magic `ZRSTAB\0\0`,
//!   version 1, monotonic generation, per-slot metadata, full CRC-32C).
//! * **LBA `2 + table_units .. data_lba`**: segment table copy B (mirrored twin
//!   of copy A).
//! * **LBA `data_lba .. total_units`**: contiguous fixed-size segment slots,
//!   each storing exact `zr_wal::segments` format-4 headers (`ZRWAL\0\0\x04`),
//!   sealed frames (`ZRB3`), and completion marks (`ZRM4`).
//!
//! # Backends
//!
//! * [`BlockDevice`] is the safe, synchronous trait beneath [`BlockStore`] that
//!   future NVMe pass-through and SPDK backends implement.
//! * [`FileBlockDevice`] runs over any [`zr_io::File`] (real OS files via
//!   [`zr_io::StdDir`], read-only views via [`zr_io::ReadOnlyDir`], or
//!   simulated disks via [`zr_io::SimDisk`]).
//! * [`NvmeBlockDevice`] adapts a Linux NVMe pass-through namespace
//!   ([`zr_io::nvme::NvmeNamespace`]) or test [`NvmeCommandRunner`] with zero
//!   `unsafe` code in this crate.
//! * `SimBlockDevice` (under `feature = "simulator"`) keeps an in-memory image
//!   with write-trace recording, prefix/suffix/sector torn-write snapshot
//!   reconstruction, and fault injection for deterministic crash testing.

pub mod device;
pub mod format;
pub mod passthrough;
pub mod store;

pub use device::{BlockDevice, FileBlockDevice, SECTOR_BYTES, check_block_range};
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub use device::{RecordedWrite, SimBlockDevice};
pub use format::{
    BlockConfig, BlockGeometry, ClusterMeta, MAX_SEGMENT_SLOTS, MAX_SEGMENT_UNITS,
    MIN_SEGMENT_SLOTS, SLOT_ENTRY_BYTES, SUPERBLOCK_A_LBA, SUPERBLOCK_B_LBA,
    SUPERBLOCK_HEADER_BYTES, SUPERBLOCK_MAGIC, SUPERBLOCK_TRAILER_BYTES, SUPERBLOCK_VERSION,
    SegmentSlot, SegmentTable, SlotState, Superblock, TABLE_A_LBA, TABLE_HEADER_BYTES, TABLE_MAGIC,
    TABLE_TRAILER_BYTES, TABLE_VERSION, compute_geometry, compute_secret_tag, table_units_for,
};
pub use passthrough::{NvmeBlockDevice, NvmeCommandRunner};
pub use store::{
    BlockBatchInfo, BlockStore, BlockStoreStats, CopyStatus, DeviceInspection, FrameSummary,
    InspectOptions, RecoveryReport, ReleaseReport, SlotInspection, dump_device_summary,
    dump_device_summary_with,
};
