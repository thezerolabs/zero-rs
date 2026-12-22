//! Strictly read-only views of a directory and its files.
//!
//! [`ReadOnlyDir`] implements [`Dir`] while rejecting every mutating call with
//! [`io::ErrorKind::PermissionDenied`]. When backed by an operating-system
//! path ([`ReadOnlyDir::open`]), files are opened with read-only permissions
//! and subdirectories are never created, so verification and backup reads work
//! even on read-only directories and never alter metadata or contents.

use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::fs::{Dir, DirLock, File, IoBuf, Pending, Ready, check_name};

/// Error returned for any operation that would mutate a read-only directory or
/// file.
fn read_only_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "directory is opened read-only",
    )
}

enum Backing {
    Path { path: PathBuf, unit: usize },
    Wrapped(Arc<dyn Dir>),
}

/// A directory opened strictly for reading.
///
/// Every call that writes, creates, removes, renames, links, syncs, locks, or
/// prepares a file fails with [`io::ErrorKind::PermissionDenied`].
/// [`Dir::subdir`] opens an existing subdirectory read-only and returns
/// [`io::ErrorKind::NotFound`] when it does not exist, without creating it.
pub struct ReadOnlyDir {
    backing: Backing,
}

impl ReadOnlyDir {
    /// Opens an existing operating-system directory read-only.
    ///
    /// Fails without creating anything if `path` does not exist or is not a
    /// directory.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Arc<ReadOnlyDir>> {
        let path = path.as_ref().to_path_buf();
        let meta = fs::metadata(&path)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a directory", path.display()),
            ));
        }
        let unit = crate::unit::unit_of_dir(&path);
        Ok(Arc::new(ReadOnlyDir {
            backing: Backing::Path { path, unit },
        }))
    }

    /// Wraps an existing [`Dir`] so that every mutating call fails with
    /// [`io::ErrorKind::PermissionDenied`] and missing subdirectories are
    /// never created.
    pub fn wrap(inner: Arc<dyn Dir>) -> Arc<ReadOnlyDir> {
        Arc::new(ReadOnlyDir {
            backing: Backing::Wrapped(inner),
        })
    }

    fn open_existing_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        check_name(name)?;
        match &self.backing {
            Backing::Path { path, .. } => {
                let child = path.join(name);
                match fs::symlink_metadata(&child) {
                    Ok(meta) if meta.file_type().is_dir() => {
                        let unit = crate::unit::unit_of_dir(&child);
                        Ok(Some(Arc::new(ReadOnlyDir {
                            backing: Backing::Path { path: child, unit },
                        })))
                    }
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e),
                }
            }
            Backing::Wrapped(inner) => Ok(inner
                .open_subdir(name)?
                .map(|sub| ReadOnlyDir::wrap(sub) as Arc<dyn Dir>)),
        }
    }
}

impl Dir for ReadOnlyDir {
    fn list(&self) -> io::Result<Vec<String>> {
        match &self.backing {
            Backing::Path { path, .. } => {
                let mut names = Vec::new();
                for entry in fs::read_dir(path)? {
                    let entry = entry?;
                    if entry.file_type()?.is_file()
                        && let Ok(name) = entry.file_name().into_string()
                    {
                        names.push(name);
                    }
                }
                Ok(names)
            }
            Backing::Wrapped(inner) => inner.list(),
        }
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        check_name(name)?;
        match &self.backing {
            Backing::Path { path, .. } => match fs::symlink_metadata(path.join(name)) {
                Ok(meta) => Ok(meta.file_type().is_file()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            },
            Backing::Wrapped(inner) => inner.exists(name),
        }
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        match &self.backing {
            Backing::Path { path, unit } => {
                let full = path.join(name);
                let meta = fs::symlink_metadata(&full)?;
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a regular file", full.display()),
                    ));
                }
                let file = crate::std_fs::StdDir::open_readonly_nofollow(&full)?;
                Ok(Box::new(OsReadOnlyFile { file, unit: *unit }))
            }
            Backing::Wrapped(inner) => Ok(Box::new(WrappedReadOnlyFile {
                inner: inner.open(name)?,
            })),
        }
    }

    fn create(&self, _name: &str) -> io::Result<Box<dyn File>> {
        Err(read_only_error())
    }

    fn remove(&self, _name: &str) -> io::Result<()> {
        Err(read_only_error())
    }

    fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
        Err(read_only_error())
    }

    fn link_into(&self, _name: &str, _subdir: &str, _to: &str) -> io::Result<()> {
        Err(read_only_error())
    }

    fn rename_from_subdir(&self, _subdir: &str, _from: &str, _to: &str) -> io::Result<()> {
        Err(read_only_error())
    }

    fn free_bytes(&self) -> Option<u64> {
        match &self.backing {
            Backing::Path { path, .. } => crate::system::free_bytes(path).ok(),
            Backing::Wrapped(inner) => inner.free_bytes(),
        }
    }

    fn sync(&self) -> io::Result<()> {
        Err(read_only_error())
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(read_only_error()))))
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.open_existing_subdir(name)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("subdirectory {name} does not exist"),
            )
        })
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.open_existing_subdir(name)
    }

    fn remove_empty_subdir(&self, _name: &str) -> io::Result<()> {
        Err(read_only_error())
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        match &self.backing {
            Backing::Path { path, .. } => {
                let mut names = Vec::new();
                for entry in fs::read_dir(path)? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir()
                        && let Ok(name) = entry.file_name().into_string()
                    {
                        names.push(name);
                    }
                }
                names.sort();
                Ok(names)
            }
            Backing::Wrapped(inner) => inner.list_subdirs(),
        }
    }

    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(read_only_error()))))
    }

    fn begin_rename(&self, _from: &str, _to: &str) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(read_only_error()))))
    }

    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        Err(read_only_error())
    }

    fn writes_in_flight(&self, _k: usize) -> io::Result<Arc<dyn Dir>> {
        Err(read_only_error())
    }

    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Err(read_only_error())
    }

    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Err(read_only_error())
    }

    fn write_unit(&self) -> usize {
        match &self.backing {
            Backing::Path { unit, .. } => *unit,
            Backing::Wrapped(inner) => inner.write_unit(),
        }
    }
}

struct OsReadOnlyFile {
    file: fs::File,
    unit: usize,
}

impl File for OsReadOnlyFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut got = 0;
        while got < buf.len() {
            let at = offset.checked_add(got as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow")
            })?;
            match self.file.read_at(&mut buf[got..], at) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(read_only_error())
    }

    fn sync(&mut self) -> io::Result<()> {
        Err(read_only_error())
    }

    fn set_len(&mut self, _len: u64) -> io::Result<()> {
        Err(read_only_error())
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(read_only_error())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        self.unit
    }
}

struct WrappedReadOnlyFile {
    inner: Box<dyn File>,
}

impl File for WrappedReadOnlyFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(read_only_error())
    }

    fn sync(&mut self) -> io::Result<()> {
        Err(read_only_error())
    }

    fn set_len(&mut self, _len: u64) -> io::Result<()> {
        Err(read_only_error())
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(read_only_error())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::std_fs::{StdDir, StdOptions};

    static TEST_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("zr-io-{tag}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn shared_lock_probe_does_not_conflict_with_shared_holds() {
        let tmp = TempDir::new("lock-sh");
        assert!(!StdDir::is_locked(&tmp.0, "lock").unwrap());
        assert!(
            StdDir::try_lock_shared_existing(&tmp.0, "lock")
                .unwrap()
                .is_none()
        );
        assert!(!tmp.0.join("lock").exists());

        fs::write(tmp.0.join("lock"), b"").unwrap();
        let sh1 = StdDir::try_lock_shared_existing(&tmp.0, "lock")
            .unwrap()
            .expect("shared lock 1");
        let sh2 = StdDir::try_lock_shared_existing(&tmp.0, "lock")
            .unwrap()
            .expect("shared lock 2");
        // Shared holders do not cause is_locked to report an exclusive lock.
        assert!(!StdDir::is_locked(&tmp.0, "lock").unwrap());
        // An exclusive lock is blocked while a shared lock is held.
        let std_dir = StdDir::open(&tmp.0, StdOptions::default()).unwrap();
        let ex_err = std_dir.lock_anywhere("lock").unwrap_err();
        assert_eq!(ex_err.kind(), io::ErrorKind::WouldBlock);
        drop(sh1);
        assert_eq!(
            std_dir.lock_anywhere("lock").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(sh2);

        let (ex, _) = std_dir.lock_anywhere("lock").unwrap();
        let _ex = ex.expect("exclusive lock");
        assert!(StdDir::is_locked(&tmp.0, "lock").unwrap());
        assert_eq!(
            StdDir::try_lock_shared_existing(&tmp.0, "lock")
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(_ex);

        // External OS shared flock does not make is_locked report true.
        let raw_sh = fs::File::open(tmp.0.join("lock")).unwrap();
        raw_sh.try_lock_shared().unwrap();
        assert!(!StdDir::is_locked(&tmp.0, "lock").unwrap());
        drop(raw_sh);

        // External OS exclusive flock makes is_locked report true.
        let raw_ex = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(tmp.0.join("lock"))
            .unwrap();
        raw_ex.try_lock().unwrap();
        assert!(StdDir::is_locked(&tmp.0, "lock").unwrap());
        drop(raw_ex);
    }

    #[test]
    fn readonly_begin_rename_offset_overflow_and_nofollow() {
        let tmp = TempDir::new("ro-nits");
        let real = tmp.0.join("real.txt");
        fs::write(&real, b"hello").unwrap();
        let link = tmp.0.join("link.txt");
        symlink(&real, &link).unwrap();

        assert!(StdDir::open_readonly_nofollow(&link).is_err());

        let ro = ReadOnlyDir::open(&tmp.0).unwrap();
        let mut pend = ro.begin_rename("real.txt", "other.txt");
        let err = pend.poll().expect("ready").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        assert!(ro.open("link.txt").is_err());
        let file = ro.open("real.txt").unwrap();
        let mut buf = [0u8; 4];
        // Offset u64::MAX must never panic from overflow (Linux pread rejects
        // negative signed offsets with EINVAL; EOF returns 0).
        let res = file.read_at(u64::MAX, &mut buf);
        assert!(matches!(res, Ok(0) | Err(_)), "unexpected result: {res:?}");
    }
}
