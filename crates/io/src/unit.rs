//! The write unit of a file (D498): the largest span of it that a write may
//! rewrite on the file's way to the medium, around the bytes it was given.
//!
//! A write rarely reaches the medium as the bytes it names. Through the page
//! cache it goes out as whole pages; past the cache, as whole blocks of the
//! direct-write alignment; and a drive writes its own physical block whole,
//! reading in what it does not get. A crash in the middle of any of those
//! can leave the whole span as neither what it held nor what it was to hold,
//! on a drive without power-loss protection. So a writer that appends to
//! acknowledged bytes puts them at risk unless its append starts in a unit
//! of its own: the log, the view store's journal and the sinks each keep
//! every append out of a unit that holds acknowledged bytes.
//!
//! The unit of a file is a power of two of at least [`MIN_WRITE_UNIT`]: the
//! largest of 4 KiB, the system's page size, the device's physical block
//! where the kernel says it, and the alignment of the file's direct writes
//! where it has one. A unit larger than [`MAX_WRITE_UNIT`] cannot be padded
//! to by the formats of this workspace, and [`checked_write_unit`] refuses
//! it with [`UnsupportedWriteUnit`].

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use crate::File;

/// The least write unit of any file: 4 KiB. A device that reports 512-byte
/// sectors may write 4 KiB physical ones whole, and the page cache writes
/// pages of at least that, so less is never trusted.
pub const MIN_WRITE_UNIT: usize = 4096;

/// The largest write unit the formats of this workspace can pad to: 64 KiB.
/// Padding to it takes at most 64 KiB − 1 bytes, the most the 16 bits of a
/// batch header's padding length can say.
pub const MAX_WRITE_UNIT: usize = 1 << 16;

/// A write unit that cannot be padded to: not a power of two, or larger
/// than [`MAX_WRITE_UNIT`]. [`checked_write_unit`] returns it inside an
/// [`io::Error`] of kind [`io::ErrorKind::Unsupported`], and the error's
/// [`get_ref`](io::Error::get_ref) finds it there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedWriteUnit {
    unit: usize,
}

impl UnsupportedWriteUnit {
    /// The unit the file reported, in bytes.
    pub fn unit(&self) -> usize {
        self.unit
    }

    /// The `UnsupportedWriteUnit` inside `error`, if it holds one.
    pub fn of(error: &io::Error) -> Option<&UnsupportedWriteUnit> {
        error.get_ref()?.downcast_ref()
    }
}

impl fmt::Display for UnsupportedWriteUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the file's write unit of {} bytes is not a power of two of at most {} bytes, so \
             nothing can be padded to it",
            self.unit, MAX_WRITE_UNIT
        )
    }
}

impl std::error::Error for UnsupportedWriteUnit {}

/// The write unit of `file` ([`File::write_unit`]), if it is a power of two
/// of at most [`MAX_WRITE_UNIT`]; otherwise an error of kind
/// [`io::ErrorKind::Unsupported`] that holds an [`UnsupportedWriteUnit`].
/// There is no fallback to writing without the unit.
pub fn checked_write_unit(file: &dyn File) -> io::Result<usize> {
    check_write_unit(file.write_unit())
}

/// `unit`, if it is a power of two of at most [`MAX_WRITE_UNIT`]; otherwise
/// the error [`checked_write_unit`] returns.
pub fn check_write_unit(unit: usize) -> io::Result<usize> {
    if unit.is_power_of_two() && unit <= MAX_WRITE_UNIT {
        Ok(unit)
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            UnsupportedWriteUnit { unit },
        ))
    }
}

/// The page size of the system, asked once: `sysconf(_SC_PAGESIZE)`. 4 KiB
/// if the system's answer is not a power of two.
pub fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: asks for a number and touches no memory.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(page)
            .ok()
            .filter(|p| p.is_power_of_two())
            .unwrap_or(MIN_WRITE_UNIT)
    })
}

/// The write unit of the files in the directory at `dir` without their
/// direct writes: the largest of [`MIN_WRITE_UNIT`], the page size and the
/// physical block of the device the directory is on, where the kernel says
/// it.
pub(crate) fn unit_of_dir(dir: &Path) -> usize {
    MIN_WRITE_UNIT
        .max(page_size())
        .max(physical_block(dir).unwrap_or(0))
}

/// The physical block of the device that holds `dir`, as the kernel's
/// sysfs says it: `/sys/dev/block/<major>:<minor>/queue/physical_block_size`,
/// or the same under the device a partition is part of. None where it says
/// nothing: a file system on no block device of its own (tmpfs, overlay,
/// btrfs), a sysfs that is not there, or an answer that is not a power of
/// two. Read only.
#[cfg(target_os = "linux")]
fn physical_block(dir: &Path) -> Option<usize> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(dir).ok()?.dev();
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    if major == 0 {
        return None;
    }
    let device = format!("/sys/dev/block/{major}:{minor}");
    ["queue/physical_block_size", "../queue/physical_block_size"]
        .iter()
        .find_map(|rest| std::fs::read_to_string(format!("{device}/{rest}")).ok())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|block| block.is_power_of_two())
}

/// Outside Linux the kernel is not asked: the page size stands.
#[cfg(not(target_os = "linux"))]
fn physical_block(_dir: &Path) -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_size_is_a_power_of_two_of_at_least_4_kib_on_this_machine() {
        let page = page_size();
        assert!(page.is_power_of_two(), "{page}");
        assert!(page >= MIN_WRITE_UNIT, "{page}");
        assert_eq!(page_size(), page);
    }

    #[test]
    fn a_unit_that_is_too_large_or_not_a_power_of_two_is_refused_by_name() {
        for unit in [1, 512, MIN_WRITE_UNIT, 16 << 10, MAX_WRITE_UNIT] {
            assert_eq!(check_write_unit(unit).unwrap(), unit);
        }
        for unit in [0, 3, 4095, 6144, MAX_WRITE_UNIT + 1, MAX_WRITE_UNIT << 1] {
            let e = check_write_unit(unit).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::Unsupported);
            assert_eq!(UnsupportedWriteUnit::of(&e).unwrap().unit(), unit);
            assert!(e.to_string().contains(&unit.to_string()), "{e}");
        }
        let other = io::Error::other("something else");
        assert!(UnsupportedWriteUnit::of(&other).is_none());
    }

    #[test]
    fn the_unit_of_a_directory_is_at_least_4_kib_and_the_page_size() {
        let dir = std::env::temp_dir();
        let unit = unit_of_dir(&dir);
        assert!(unit.is_power_of_two(), "{unit}");
        assert!(unit >= MIN_WRITE_UNIT.max(page_size()), "{unit}");
        if let Some(block) = physical_block(&dir) {
            assert!(unit >= block, "{unit} {block}");
        }
        println!(
            "{}: page {}, physical block {:?}, unit {unit}",
            dir.display(),
            page_size(),
            physical_block(&dir)
        );
    }

    /// The build server's disk reports 512-byte physical blocks on a
    /// partition, so the answer comes from the device the partition is part
    /// of, and the unit stays 4 KiB.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_physical_block_of_a_partition_comes_from_its_device_and_tmpfs_has_none() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir();
        let dev = std::fs::metadata(&dir).unwrap().dev();
        let own = format!(
            "/sys/dev/block/{}:{}/queue/physical_block_size",
            libc::major(dev),
            libc::minor(dev)
        );
        let parent = format!(
            "/sys/dev/block/{}:{}/../queue/physical_block_size",
            libc::major(dev),
            libc::minor(dev)
        );
        let said = std::fs::read_to_string(&own)
            .or_else(|_| std::fs::read_to_string(&parent))
            .ok()
            .and_then(|t| t.trim().parse::<usize>().ok());
        assert_eq!(physical_block(&dir), said);
        if Path::new("/dev/shm").is_dir() {
            assert_eq!(physical_block(Path::new("/dev/shm")), None);
            assert_eq!(
                unit_of_dir(Path::new("/dev/shm")),
                MIN_WRITE_UNIT.max(page_size())
            );
        }
    }
}
