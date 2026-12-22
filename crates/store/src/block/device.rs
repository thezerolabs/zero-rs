//! Synchronous block-device seam, file-backed implementation, and deterministic
//! fault-injecting in-memory device for crash testing.

use std::io;
#[cfg(any(test, feature = "simulator"))]
use std::sync::atomic::{AtomicU64, Ordering};

use zr_io::{Dir, File};
use zr_wal::segments::{MAX_UNIT, MIN_UNIT};

use crate::block::format::{SUPERBLOCK_HEADER_BYTES, Superblock};
use crate::util::read_full;

/// Standard 512-byte physical sector size used by torn-write crash simulations.
pub const SECTOR_BYTES: usize = 512;

/// Sentinel indicating no read fault countdown is armed.
#[cfg(any(test, feature = "simulator"))]
const NO_READ_FAULT: u64 = u64::MAX;

/// Candidate logical write unit sizes checked when probing an unknown image.
const CANDIDATE_UNITS: [u32; 5] = [4096, 8192, 16_384, 32_768, 65_536];

/// Synchronous, block-addressed storage beneath [`BlockStore`](super::BlockStore).
///
/// Addresses (`lba`) count logical write units of [`BlockDevice::unit_bytes`]
/// bytes each, starting at `0`. Buffers passed to [`BlockDevice::read_units`]
/// and [`BlockDevice::write_units_fua`] must be non-empty multiples of
/// `unit_bytes` and must fit within [`BlockDevice::total_units`].
///
/// Pass-through NVMe and SPDK backends implement this trait outside
/// `zero-rs-store` (or behind dedicated adapters) while keeping all store logic
/// in safe Rust.
pub trait BlockDevice: Send {
    /// Size of one logical write unit in bytes.
    fn unit_bytes(&self) -> u32;

    /// Total capacity of the device in logical write units.
    fn total_units(&self) -> u64;

    /// Reads `buf.len() / unit_bytes()` contiguous units starting at `lba`.
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] if `buf` is empty, is not a
    /// multiple of `unit_bytes()`, or extends past `total_units()`.
    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Writes `data.len() / unit_bytes()` contiguous units starting at `lba`
    /// with force-unit-access (FUA) durability semantics.
    ///
    /// Returning `Ok(())` guarantees every byte in `data` is durable on stable
    /// storage. Returning `Err(_)` leaves the addressed units in an unknown
    /// state (possibly partially written or torn at sector boundaries); the
    /// caller must stop without retrying or issuing a compensating flush.
    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()>;

    /// Issues an explicit device cache flush barrier.
    ///
    /// On error, the caller must stop without retrying.
    fn flush(&mut self) -> io::Result<()>;
}

impl<D: BlockDevice + ?Sized> BlockDevice for Box<D> {
    fn unit_bytes(&self) -> u32 {
        (**self).unit_bytes()
    }

    fn total_units(&self) -> u64 {
        (**self).total_units()
    }

    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_units(lba, buf)
    }

    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()> {
        (**self).write_units_fua(lba, data)
    }

    fn flush(&mut self) -> io::Result<()> {
        (**self).flush()
    }
}

impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {
    fn unit_bytes(&self) -> u32 {
        (**self).unit_bytes()
    }

    fn total_units(&self) -> u64 {
        (**self).total_units()
    }

    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_units(lba, buf)
    }

    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()> {
        (**self).write_units_fua(lba, data)
    }

    fn flush(&mut self) -> io::Result<()> {
        (**self).flush()
    }
}

/// Validates that `unit_bytes` is a power of two within [`MIN_UNIT`]..=[`MAX_UNIT`].
pub(crate) fn check_unit_size(unit_bytes: u32) -> io::Result<usize> {
    if !unit_bytes.is_power_of_two() || !(MIN_UNIT..=MAX_UNIT).contains(&unit_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unit size {unit_bytes} must be a power of two in {MIN_UNIT}..={MAX_UNIT}"),
        ));
    }
    usize::try_from(unit_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unit size {unit_bytes} does not fit usize"),
        )
    })
}

/// Validates alignment and bounds for a block read or write, returning
/// `(byte_offset, unit_count)` with checked arithmetic.
pub fn check_block_range(
    unit_bytes: u32,
    total_units: u64,
    lba: u64,
    byte_len: usize,
) -> io::Result<(u64, u64)> {
    let unit = check_unit_size(unit_bytes)?;
    if byte_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "block I/O buffer must not be empty",
        ));
    }
    if !byte_len.is_multiple_of(unit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("block I/O length {byte_len} is not a multiple of unit size {unit}"),
        ));
    }
    let units = (byte_len / unit) as u64;
    let end = lba.checked_add(units).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "block I/O LBA range overflows u64",
        )
    })?;
    if end > total_units {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("block I/O range {lba}..{end} exceeds device capacity {total_units}"),
        ));
    }
    let byte_offset = lba.checked_mul(u64::from(unit_bytes)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "block I/O byte offset overflows u64",
        )
    })?;
    let byte_len_u64 = u64::try_from(byte_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "block I/O length overflows u64",
        )
    })?;
    byte_offset.checked_add(byte_len_u64).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "block I/O end offset overflows u64",
        )
    })?;
    Ok((byte_offset, units))
}

/// Computes `total_units * unit_bytes` using checked arithmetic, rejecting zero capacity.
fn checked_total_bytes(unit_bytes: u32, total_units: u64) -> io::Result<u64> {
    check_unit_size(unit_bytes)?;
    if total_units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "block device must have at least one unit",
        ));
    }
    total_units
        .checked_mul(u64::from(unit_bytes))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "block device byte capacity overflows u64",
            )
        })
}

/// Checks that `unit_bytes` respects a writable file's underlying write unit.
fn check_file_write_alignment(unit_bytes: u32, file_write_unit: usize) -> io::Result<()> {
    let unit = check_unit_size(unit_bytes)?;
    if file_write_unit == 0
        || !file_write_unit.is_power_of_two()
        || !unit.is_multiple_of(file_write_unit)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "block device unit size {unit} is not a multiple of underlying write unit {file_write_unit}"
            ),
        ));
    }
    Ok(())
}

/// Allocates a zero-filled `Vec<u8>` without aborting on out-of-memory.
fn try_zero_vec(len: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!("cannot allocate {len} bytes for block device buffer"),
        )
    })?;
    buf.resize(len, 0);
    Ok(buf)
}

/// Plain file-backed [`BlockDevice`] implemented over [`zr_io::File`].
///
/// Works identically over real OS files ([`zr_io::StdDir`]), strictly read-only
/// views ([`zr_io::ReadOnlyDir`]), and simulated disks ([`zr_io::SimDisk`]).
/// Every [`BlockDevice::write_units_fua`] writes at the exact unit offset and
/// syncs the file immediately without retrying on error.
pub struct FileBlockDevice {
    file: Box<dyn File>,
    unit_bytes: u32,
    total_units: u64,
}

impl FileBlockDevice {
    /// Creates a new pre-sized, synced file in `dir` and wraps it as a block device.
    ///
    /// Fails if `name` already exists, if `unit_bytes` is not a valid unit size
    /// or not a multiple of `dir.write_unit()`, or if the byte size overflows `u64`.
    pub fn create(
        dir: &dyn Dir,
        name: &str,
        unit_bytes: u32,
        total_units: u64,
    ) -> io::Result<Self> {
        let total_bytes = checked_total_bytes(unit_bytes, total_units)?;
        check_file_write_alignment(unit_bytes, dir.write_unit())?;
        let mut file = dir.create(name)?;
        file.set_len(total_bytes)?;
        file.sync()?;
        dir.sync()?;
        Ok(Self {
            file,
            unit_bytes,
            total_units,
        })
    }

    /// Opens an existing file in `dir` using `unit_bytes`, deriving `total_units`
    /// from the file's length.
    pub fn open(dir: &dyn Dir, name: &str, unit_bytes: u32) -> io::Result<Self> {
        let file = dir.open(name)?;
        Self::open_file(file, unit_bytes)
    }

    /// Opens an existing file in `dir` by probing its superblock copy A or B
    /// to discover `unit_bytes`.
    pub fn open_auto(dir: &dyn Dir, name: &str) -> io::Result<Self> {
        let file = dir.open(name)?;
        let unit_bytes = Self::probe_unit_bytes(&*file)?;
        Self::open_file(file, unit_bytes)
    }

    /// Wraps an open [`File`] with an explicit capacity of `total_units`.
    ///
    /// Fails if the file is shorter than `total_units * unit_bytes`.
    pub fn from_file(file: Box<dyn File>, unit_bytes: u32, total_units: u64) -> io::Result<Self> {
        let total_bytes = checked_total_bytes(unit_bytes, total_units)?;
        let actual = file.len()?;
        if actual < total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "backing file length {actual} is smaller than required {total_bytes} bytes"
                ),
            ));
        }
        Ok(Self {
            file,
            unit_bytes,
            total_units,
        })
    }

    /// Wraps an open [`File`] whose length must be a positive multiple of `unit_bytes`.
    ///
    /// Uses [`File::len`], which reports byte size for regular backing files;
    /// raw block or NVMe character devices should implement [`BlockDevice`]
    /// directly using device-specific namespace capacity queries.
    pub fn open_file(file: Box<dyn File>, unit_bytes: u32) -> io::Result<Self> {
        check_unit_size(unit_bytes)?;
        let actual = file.len()?;
        let unit_u64 = u64::from(unit_bytes);
        if actual == 0 || !actual.is_multiple_of(unit_u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("backing file length {actual} is not a positive multiple of {unit_bytes}"),
            ));
        }
        Ok(Self {
            file,
            unit_bytes,
            total_units: actual / unit_u64,
        })
    }

    /// Probes superblock copy A (offset 0) and candidate copy B offsets to
    /// discover `unit_bytes`.
    ///
    /// Prefers a full-unit [`Superblock::decode`] match (copy A first, then
    /// copy B across valid power-of-two unit sizes) so a torn copy A whose
    /// 160-byte header checksum passes cannot shadow a complete copy B. Falls
    /// back to a header-only match only when neither full copy validates, so
    /// offline inspection tools can still open and report damaged images.
    pub fn probe_unit_bytes(file: &dyn File) -> io::Result<u32> {
        let mut head = [0u8; SUPERBLOCK_HEADER_BYTES];
        let mut header_fallback: Option<u32> = None;

        if read_full(file, 0, &mut head)?
            && let Some(unit) = Superblock::probe_header_unit_bytes(&head, 0)
        {
            header_fallback = Some(unit);
            let mut full = try_zero_vec(unit as usize)?;
            if read_full(file, 0, &mut full)? && Superblock::decode(&full, 0).is_ok() {
                return Ok(unit);
            }
        }
        for candidate in CANDIDATE_UNITS {
            let off = u64::from(candidate);
            if read_full(file, off, &mut head)?
                && Superblock::probe_header_unit_bytes(&head, 1) == Some(candidate)
            {
                header_fallback.get_or_insert(candidate);
                let mut full = try_zero_vec(candidate as usize)?;
                if read_full(file, off, &mut full)? && Superblock::decode(&full, 1).is_ok() {
                    return Ok(candidate);
                }
            }
        }
        if let Some(unit) = header_fallback {
            return Ok(unit);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "could not detect a valid block store superblock unit size",
        ))
    }

    /// Consumes the wrapper and returns the underlying [`File`].
    pub fn into_inner(self) -> Box<dyn File> {
        self.file
    }
}

impl BlockDevice for FileBlockDevice {
    fn unit_bytes(&self) -> u32 {
        self.unit_bytes
    }

    fn total_units(&self) -> u64 {
        self.total_units
    }

    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let (byte_offset, _) =
            check_block_range(self.unit_bytes, self.total_units, lba, buf.len())?;
        if !read_full(&*self.file, byte_offset, buf)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read at LBA {lba} (byte offset {byte_offset})"),
            ));
        }
        Ok(())
    }

    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()> {
        let (byte_offset, _) =
            check_block_range(self.unit_bytes, self.total_units, lba, data.len())?;
        check_file_write_alignment(self.unit_bytes, self.file.write_unit())?;
        self.file.write_at(byte_offset, data)?;
        self.file.sync()
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.sync()
    }
}

/// One completed [`BlockDevice::write_units_fua`] entry recorded by `SimBlockDevice`.
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedWrite {
    /// Zero-based index of this write in the recording.
    pub index: usize,
    /// Starting logical block address (unit index).
    pub lba: u64,
    /// Previous bytes at `lba..lba + units` immediately before the write.
    pub before: Vec<u8>,
    /// New bytes written at `lba..lba + units`.
    pub after: Vec<u8>,
}

/// Configured write fault for `SimBlockDevice`.
#[cfg(any(test, feature = "simulator"))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct WriteFault {
    remaining_successes: usize,
    torn_prefix_bytes: usize,
}

/// Deterministic, fault-injecting in-memory [`BlockDevice`].
///
/// Optionally records every durable write with its `before` and `after` images
/// so tests can reconstruct exact crash cuts at every write boundary, prefix
/// tears, suffix tears, and arbitrary sector-subset tears within any single
/// `write_units_fua` call.
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub struct SimBlockDevice {
    unit_bytes: u32,
    total_units: u64,
    image: Vec<u8>,
    recording: bool,
    initial_image: Vec<u8>,
    recorded: Vec<RecordedWrite>,
    read_count: AtomicU64,
    write_count: u64,
    flush_count: u64,
    write_fault: Option<WriteFault>,
    flush_fault: Option<usize>,
    read_fault: AtomicU64,
}

#[cfg(any(test, feature = "simulator"))]
impl SimBlockDevice {
    /// Creates a zero-filled in-memory block device with write recording disabled.
    pub fn new(unit_bytes: u32, total_units: u64) -> io::Result<Self> {
        let total_bytes = checked_total_bytes(unit_bytes, total_units)?;
        let len = usize::try_from(total_bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("simulated device size {total_bytes} exceeds usize"),
            )
        })?;
        let image = try_zero_vec(len)?;
        Ok(Self {
            unit_bytes,
            total_units,
            image,
            recording: false,
            initial_image: Vec::new(),
            recorded: Vec::new(),
            read_count: AtomicU64::new(0),
            write_count: 0,
            flush_count: 0,
            write_fault: None,
            flush_fault: None,
            read_fault: AtomicU64::new(NO_READ_FAULT),
        })
    }

    /// Creates a zero-filled in-memory block device with write recording enabled.
    pub fn recording(unit_bytes: u32, total_units: u64) -> io::Result<Self> {
        let mut dev = Self::new(unit_bytes, total_units)?;
        dev.set_recording(true)?;
        Ok(dev)
    }

    /// Wraps an existing raw device image whose length is a positive multiple
    /// of `unit_bytes`.
    pub fn from_image(unit_bytes: u32, image: Vec<u8>) -> io::Result<Self> {
        let unit = check_unit_size(unit_bytes)?;
        if image.is_empty() || !image.len().is_multiple_of(unit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "device image length {} is not a positive multiple of {unit}",
                    image.len()
                ),
            ));
        }
        let total_units = (image.len() / unit) as u64;
        Ok(Self {
            unit_bytes,
            total_units,
            image,
            recording: false,
            initial_image: Vec::new(),
            recorded: Vec::new(),
            read_count: AtomicU64::new(0),
            write_count: 0,
            flush_count: 0,
            write_fault: None,
            flush_fault: None,
            read_fault: AtomicU64::new(NO_READ_FAULT),
        })
    }

    /// Enables or disables write trace recording.
    ///
    /// Enabling resets the baseline image to the current device contents and
    /// clears any previously recorded entries.
    pub fn set_recording(&mut self, enabled: bool) -> io::Result<()> {
        self.recording = enabled;
        self.recorded.clear();
        self.initial_image.clear();
        if enabled {
            self.initial_image
                .try_reserve_exact(self.image.len())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "cannot allocate recording baseline image",
                    )
                })?;
            self.initial_image.extend_from_slice(&self.image);
        }
        Ok(())
    }

    /// Snapshots the current image as a new recording baseline and clears the
    /// recorded write list.
    pub fn reset_recording(&mut self) -> io::Result<()> {
        self.set_recording(true)
    }

    /// Returns all writes recorded since recording was enabled or reset.
    pub fn recorded_writes(&self) -> &[RecordedWrite] {
        &self.recorded
    }

    /// Clones the device's current bytes into an independent, clean
    /// [`SimBlockDevice`] with no armed faults.
    pub fn clone_image(&self) -> io::Result<Self> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(self.image.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "cannot clone simulated block device image",
            )
        })?;
        copy.extend_from_slice(&self.image);
        Self::from_image(self.unit_bytes, copy)
    }

    /// Reconstructs the exact device image after applying the first
    /// `applied_writes` recorded writes (`0..=recorded_writes().len()`).
    pub fn snapshot_at(&self, applied_writes: usize) -> io::Result<Self> {
        if !self.recording {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write recording is not enabled on this simulated device",
            ));
        }
        if applied_writes > self.recorded.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "applied_writes ({applied_writes}) exceeds recorded write count ({})",
                    self.recorded.len()
                ),
            ));
        }
        let mut img = Vec::new();
        img.try_reserve_exact(self.initial_image.len())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "cannot allocate crash snapshot image",
                )
            })?;
        img.extend_from_slice(&self.initial_image);
        for w in &self.recorded[..applied_writes] {
            let (off, _) =
                check_block_range(self.unit_bytes, self.total_units, w.lba, w.after.len())?;
            let start = usize::try_from(off).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "snapshot offset overflows usize",
                )
            })?;
            let end = start.checked_add(w.after.len()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "snapshot range overflows usize",
                )
            })?;
            img[start..end].copy_from_slice(&w.after);
        }
        Self::from_image(self.unit_bytes, img)
    }

    /// Reconstructs the device image right before recorded write `write_index`,
    /// with only the first `kept_bytes` of that write applied (prefix tear).
    pub fn snapshot_torn_prefix(&self, write_index: usize, kept_bytes: usize) -> io::Result<Self> {
        self.snapshot_torn_range(write_index, |dst, src| {
            let n = kept_bytes.min(src.len());
            dst[..n].copy_from_slice(&src[..n]);
        })
    }

    /// Reconstructs the device image right before recorded write `write_index`,
    /// with only the last `kept_bytes` of that write applied (out-of-order
    /// suffix tear).
    pub fn snapshot_torn_suffix(&self, write_index: usize, kept_bytes: usize) -> io::Result<Self> {
        self.snapshot_torn_range(write_index, |dst, src| {
            let n = kept_bytes.min(src.len());
            let from = src.len() - n;
            dst[from..].copy_from_slice(&src[from..]);
        })
    }

    /// Reconstructs the device image right before recorded write `write_index`,
    /// applying every `sector_bytes`-sized chunk `s` where `keep(s)` is `true`.
    pub fn snapshot_torn_sectors(
        &self,
        write_index: usize,
        sector_bytes: usize,
        keep: impl Fn(usize) -> bool,
    ) -> io::Result<Self> {
        if sector_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sector_bytes must be non-zero",
            ));
        }
        self.snapshot_torn_range(write_index, |dst, src| {
            for (idx, (d, s)) in dst
                .chunks_mut(sector_bytes)
                .zip(src.chunks(sector_bytes))
                .enumerate()
            {
                if keep(idx) {
                    d.copy_from_slice(s);
                }
            }
        })
    }

    fn snapshot_torn_range(
        &self,
        write_index: usize,
        apply: impl FnOnce(&mut [u8], &[u8]),
    ) -> io::Result<Self> {
        let Some(w) = self.recorded.get(write_index) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write_index ({write_index}) out of bounds (len {})",
                    self.recorded.len()
                ),
            ));
        };
        let mut snap = self.snapshot_at(write_index)?;
        let (off, _) = check_block_range(self.unit_bytes, self.total_units, w.lba, w.after.len())?;
        let start = usize::try_from(off).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot offset overflows usize",
            )
        })?;
        let end = start.checked_add(w.after.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "snapshot range overflows usize",
            )
        })?;
        apply(&mut snap.image[start..end], &w.after);
        Ok(snap)
    }

    /// Arms a one-shot write failure after `succeed_count` successful writes,
    /// leaving target bytes untouched on the failing write.
    pub fn fail_write_after(&mut self, succeed_count: usize) {
        self.write_fault = Some(WriteFault {
            remaining_successes: succeed_count,
            torn_prefix_bytes: 0,
        });
    }

    /// Arms a one-shot write failure after `succeed_count` successful writes,
    /// persisting `torn_prefix_bytes` (clamped to the write buffer length)
    /// before returning an I/O error.
    pub fn fail_write_torn_after(&mut self, succeed_count: usize, torn_prefix_bytes: usize) {
        self.write_fault = Some(WriteFault {
            remaining_successes: succeed_count,
            torn_prefix_bytes,
        });
    }

    /// Arms a one-shot flush failure after `succeed_count` successful flushes.
    pub fn fail_flush_after(&mut self, succeed_count: usize) {
        self.flush_fault = Some(succeed_count);
    }

    /// Arms a one-shot read failure after `succeed_count` successful reads.
    pub fn fail_read_after(&mut self, succeed_count: usize) {
        let count = u64::try_from(succeed_count)
            .unwrap_or(NO_READ_FAULT - 1)
            .min(NO_READ_FAULT - 1);
        self.read_fault.store(count, Ordering::Relaxed);
    }

    /// Disarms all pending read, write, and flush faults.
    pub fn clear_faults(&mut self) {
        self.write_fault = None;
        self.flush_fault = None;
        self.read_fault.store(NO_READ_FAULT, Ordering::Relaxed);
    }

    /// Overwrites raw bytes at `byte_offset` directly (bypassing write recording
    /// and faults) to simulate media corruption.
    pub fn corrupt_bytes(&mut self, byte_offset: u64, data: &[u8]) -> io::Result<()> {
        let start = usize::try_from(byte_offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "byte_offset overflows usize")
        })?;
        let end = start.checked_add(data.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "corrupt range overflows usize")
        })?;
        let dst = self.image.get_mut(start..end).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "corrupt range exceeds device image length",
            )
        })?;
        dst.copy_from_slice(data);
        Ok(())
    }

    /// Flips bit `bit` (`0..8`) of the byte at `byte_offset`.
    pub fn flip_bit(&mut self, byte_offset: u64, bit: u8) -> io::Result<()> {
        if bit >= 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bit index {bit} must be in 0..8"),
            ));
        }
        let idx = usize::try_from(byte_offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "byte_offset overflows usize")
        })?;
        let byte = self.image.get_mut(idx).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "byte_offset exceeds device image length",
            )
        })?;
        *byte ^= 1u8 << bit;
        Ok(())
    }

    /// Returns the entire backing device image as a byte slice.
    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// Returns the byte slice for logical unit `lba`, if in bounds.
    pub fn unit_slice(&self, lba: u64) -> Option<&[u8]> {
        let unit = usize::try_from(self.unit_bytes).ok()?;
        let start = usize::try_from(lba.checked_mul(u64::from(self.unit_bytes))?).ok()?;
        let end = start.checked_add(unit)?;
        self.image.get(start..end)
    }

    /// Returns a mutable byte slice for logical unit `lba`, if in bounds.
    pub fn unit_slice_mut(&mut self, lba: u64) -> Option<&mut [u8]> {
        let unit = usize::try_from(self.unit_bytes).ok()?;
        let start = usize::try_from(lba.checked_mul(u64::from(self.unit_bytes))?).ok()?;
        let end = start.checked_add(unit)?;
        self.image.get_mut(start..end)
    }

    /// Total number of `read_units` calls that passed range validation.
    pub fn read_count(&self) -> u64 {
        self.read_count.load(Ordering::Relaxed)
    }

    /// Total number of `write_units_fua` calls that passed range validation.
    pub fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Total number of `flush` calls issued.
    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }

    fn take_read_fault(&self) -> bool {
        let mut cur = self.read_fault.load(Ordering::Relaxed);
        loop {
            if cur == NO_READ_FAULT {
                return false;
            }
            let next = if cur == 0 { NO_READ_FAULT } else { cur - 1 };
            match self.read_fault.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return cur == 0,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(any(test, feature = "simulator"))]
impl BlockDevice for SimBlockDevice {
    fn unit_bytes(&self) -> u32 {
        self.unit_bytes
    }

    fn total_units(&self) -> u64 {
        self.total_units
    }

    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        let (off, _) = check_block_range(self.unit_bytes, self.total_units, lba, buf.len())?;
        self.read_count.fetch_add(1, Ordering::Relaxed);
        if self.take_read_fault() {
            return Err(io::Error::other(format!(
                "injected read fault at LBA {lba}"
            )));
        }
        let start = usize::try_from(off).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "read offset overflows usize")
        })?;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "read range overflows usize")
        })?;
        buf.copy_from_slice(&self.image[start..end]);
        Ok(())
    }

    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()> {
        let (off, _) = check_block_range(self.unit_bytes, self.total_units, lba, data.len())?;
        self.write_count = self.write_count.saturating_add(1);
        let start = usize::try_from(off).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "write offset overflows usize")
        })?;
        let end = start.checked_add(data.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "write range overflows usize")
        })?;
        if let Some(mut fault) = self.write_fault {
            if fault.remaining_successes == 0 {
                self.write_fault = None;
                let kept = fault.torn_prefix_bytes.min(data.len());
                if kept > 0 {
                    self.image[start..start + kept].copy_from_slice(&data[..kept]);
                }
                return Err(io::Error::other(format!(
                    "injected write fault at LBA {lba}"
                )));
            }
            fault.remaining_successes -= 1;
            self.write_fault = Some(fault);
        }
        if self.recording {
            let index = self.recorded.len();
            self.recorded.push(RecordedWrite {
                index,
                lba,
                before: self.image[start..end].to_vec(),
                after: data.to_vec(),
            });
        }
        self.image[start..end].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_count = self.flush_count.saturating_add(1);
        if let Some(rem) = self.flush_fault {
            if rem == 0 {
                self.flush_fault = None;
                return Err(io::Error::other("injected flush fault"));
            }
            self.flush_fault = Some(rem - 1);
        }
        Ok(())
    }
}
