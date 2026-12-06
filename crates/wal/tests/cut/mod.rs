//! A power switch for a simulated disk, and a record of the calls made
//! through it.
//!
//! The power is cut right after one call that changes a file, a directory
//! or what is durable: a write that has reached the cache and is not synced
//! yet is then lost, kept, torn by sectors of 512 bytes or torn by blocks of
//! 4 KiB, as the disk's faults say ([`ways`]). Tried after every call of an
//! operation in turn, a test holds for any number of calls the operation is
//! made of.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimDisk};

/// The power switch of a disk.
pub struct Cut {
    pub disk: SimDisk,
    /// Calls left before the power is cut; 0 while no cut is set.
    pub left: AtomicU64,
    /// Whether the power was cut. Nothing answers after that.
    pub happened: AtomicBool,
    /// The sync of a file, counted from 1 among those made through the
    /// switch, that the disk fails as it fails any sync; 0 for none.
    pub fail_sync: AtomicU64,
    syncs: AtomicU64,
    /// The read of a file, counted from 1 among those made through the
    /// switch, that fails; 0 for none.
    pub fail_read: AtomicU64,
    reads: AtomicU64,
    /// Every call that changed something, and every read failed, in order:
    /// what it was and the name it was made on.
    calls: Mutex<Vec<String>>,
    /// The name each file opened or made through the switch goes by now: a
    /// call through a file renamed since is recorded on its new name.
    names: Mutex<Vec<Weak<Mutex<String>>>>,
}

impl Cut {
    pub fn new(disk: &SimDisk) -> Arc<Cut> {
        Arc::new(Cut {
            disk: disk.clone(),
            left: AtomicU64::new(0),
            happened: AtomicBool::new(false),
            fail_sync: AtomicU64::new(0),
            syncs: AtomicU64::new(0),
            fail_read: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            calls: Mutex::new(Vec::new()),
            names: Mutex::new(Vec::new()),
        })
    }

    /// The directory at `path`, through this switch.
    pub fn dir(self: &Arc<Cut>, path: &str) -> Arc<dyn Dir> {
        Arc::new(CutDir {
            inner: self.disk.dir(path),
            cut: self.clone(),
        })
    }

    /// The calls made since this was last asked, oldest first.
    pub fn calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn alive(&self) -> io::Result<()> {
        if self.happened.load(Ordering::SeqCst) {
            return Err(io::Error::other("the power is cut"));
        }
        Ok(())
    }

    fn record(&self, what: String) {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(what);
    }

    /// The files known by `from` go by `to`.
    fn renamed(&self, from: &str, to: &str) {
        let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
        names.retain(|n| n.strong_count() > 0);
        for name in names.iter().filter_map(Weak::upgrade) {
            let mut name = name.lock().unwrap_or_else(|e| e.into_inner());
            if *name == from {
                *name = to.to_string();
            }
        }
    }

    /// A call that changed something has returned.
    fn called(&self, what: String) {
        self.record(what);
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return;
        }
        self.left.store(left - 1, Ordering::SeqCst);
        if left == 1 {
            self.disk.crash();
            self.happened.store(true, Ordering::SeqCst);
        }
    }
}

struct CutDir {
    inner: Arc<dyn Dir>,
    cut: Arc<Cut>,
}

impl CutDir {
    fn file(&self, name: &str, inner: Box<dyn File>) -> Box<dyn File> {
        let name = Arc::new(Mutex::new(name.to_string()));
        self.cut
            .names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::downgrade(&name));
        Box::new(CutFile {
            inner,
            name,
            cut: self.cut.clone(),
        })
    }
}

impl Dir for CutDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.cut.alive()?;
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.cut.alive()?;
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.cut.alive()?;
        Ok(self.file(name, self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.cut.alive()?;
        let file = self.inner.create(name)?;
        self.cut.called(format!("create {name}"));
        Ok(self.file(name, file))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.remove(name)?;
        self.cut.called(format!("remove {name}"));
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.rename(from, to)?;
        self.cut.renamed(from, to);
        self.cut.called(format!("rename {from} {to}"));
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.sync()?;
        self.cut.called("sync the directory".to_string());
        Ok(())
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.cut.alive()?;
        Ok(Arc::new(CutDir {
            inner: self.inner.subdir(name)?,
            cut: self.cut.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        let pending = self.inner.begin_prepare(name, len);
        self.cut.called(format!("prepare {name}"));
        pending
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.cut.alive()?;
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.cut.alive()?;
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct CutFile {
    inner: Box<dyn File>,
    /// The name the file goes by now.
    name: Arc<Mutex<String>>,
    cut: Arc<Cut>,
}

impl CutFile {
    fn name(&self) -> String {
        self.name.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl File for CutFile {
    fn len(&self) -> io::Result<u64> {
        self.cut.alive()?;
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.cut.alive()?;
        let n = self.cut.reads.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.cut.fail_read.load(Ordering::SeqCst) {
            self.cut.record(format!("a failed read of {}", self.name()));
            return Err(io::Error::other("the read fails"));
        }
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.write_at(offset, data)?;
        self.cut.called(format!(
            "write {} at {offset}, {} bytes",
            self.name(),
            data.len()
        ));
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.cut.alive()?;
        let n = self.cut.syncs.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.cut.fail_sync.load(Ordering::SeqCst) {
            // The disk's own failure, with what it does to the medium.
            self.cut.disk.fail_next_syncs(1);
        }
        self.inner.sync()?;
        self.cut.called(format!("sync {}", self.name()));
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.set_len(len)?;
        self.cut
            .called(format!("set the length of {}", self.name()));
        Ok(())
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.begin_write_sync(offset, buf)?;
        self.cut.called(format!("write and sync {}", self.name()));
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout);
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

/// Each way a crash can treat every write that was not synced.
pub fn ways() -> [(&'static str, Faults); 4] {
    let torn = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    [
        (
            "lost",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
        ),
        (
            "kept",
            Faults {
                crash_keep: (1, 1),
                ..Faults::default()
            },
        ),
        ("torn by sectors of 512 bytes", torn.clone()),
        (
            "torn by blocks of 4 KiB",
            Faults {
                crash_tear_block: (1, 1),
                ..torn
            },
        ),
    ]
}
