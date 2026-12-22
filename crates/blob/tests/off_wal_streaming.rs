//! Streaming heap-bound and mid-pass mutation tests for
//! [`zero_rs_blob::ContentAddressedBlobStore::read_verified_into`].

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use zero_rs_blob::{
    ContentAddressedBlobStore, OFF_WAL_BLOB_HEADER_LEN, OffWalBlobError, OffWalBlobSink,
    OffWalBlobSource,
};
use zr_base::alloc::Counting;
use zr_base::{KeyScopeId, NamespaceId};
use zr_io::{Dir, DirLock, File, Pending, SimClock, SimDisk};

#[global_allocator]
static ALLOC: Counting = Counting::keeping_bytes();

struct SamplingSink {
    baseline: usize,
    peak_delta: usize,
    bytes_written: u64,
}

impl SamplingSink {
    fn new(baseline: usize) -> Self {
        Self {
            baseline,
            peak_delta: 0,
            bytes_written: 0,
        }
    }

    fn record_peak(&mut self) {
        let delta = ALLOC.bytes().saturating_sub(self.baseline);
        if delta > self.peak_delta {
            self.peak_delta = delta;
        }
    }
}

impl Write for SamplingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.record_peak();
        self.bytes_written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.record_peak();
        Ok(())
    }
}

struct SamplingFile {
    inner: Box<dyn File>,
    baseline: usize,
    peak_delta: Arc<AtomicUsize>,
}

impl File for SamplingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let delta = ALLOC.bytes().saturating_sub(self.baseline);
        self.peak_delta.fetch_max(delta, Ordering::Relaxed);
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, buf)
    }

    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct SamplingDir {
    inner: Arc<dyn Dir>,
    baseline: usize,
    peak_delta: Arc<AtomicUsize>,
}

impl Dir for SamplingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let inner = self.inner.open(name)?;
        Ok(Box::new(SamplingFile {
            inner,
            baseline: self.baseline,
            peak_delta: Arc::clone(&self.peak_delta),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(Self {
            inner: self.inner.subdir(name)?,
            baseline: self.baseline,
            peak_delta: Arc::clone(&self.peak_delta),
        }))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|child| {
            Arc::new(Self {
                inner: child,
                baseline: self.baseline,
                peak_delta: Arc::clone(&self.peak_delta),
            }) as Arc<dyn Dir>
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct FlipAfterFirstWriteSink {
    disk: SimDisk,
    scope_dir: String,
    file_name: String,
    flipped: AtomicBool,
}

impl Write for FlipAfterFirstWriteSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.flipped.swap(true, Ordering::SeqCst) {
            // Corrupt a payload byte not yet read by pass 2 so pass 2 detects it at EOF.
            let target_offset = OFF_WAL_BLOB_HEADER_LEN as u64 + 128 * 1024;
            assert!(
                self.disk
                    .corrupt(&self.scope_dir, &self.file_name, target_offset, 0x01)
            );
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn read_verified_into_streams_4mib_within_256kib_peak_heap() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(4640, clock);
    let ns = NamespaceId::new(1);
    let ks = KeyScopeId::new(2);
    let size = 4 * 1024 * 1024usize;
    let payload: Vec<u8> = (0..size)
        .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
        .collect();

    let writer_store = ContentAddressedBlobStore::open(disk.dir("blobs"));
    let blob_ref = writer_store.put_bytes(ns, ks, 1, &payload).unwrap();
    drop(payload);

    let baseline = ALLOC.bytes();
    let peak_delta = Arc::new(AtomicUsize::new(0));
    let reader_dir: Arc<dyn Dir> = Arc::new(SamplingDir {
        inner: disk.dir("blobs"),
        baseline,
        peak_delta: Arc::clone(&peak_delta),
    });
    let reader_store = ContentAddressedBlobStore::open(reader_dir);
    let mut sink = SamplingSink::new(baseline);

    ALLOC.start_here();
    let n = reader_store
        .read_verified_into(&blob_ref, &mut sink)
        .unwrap();
    let _alloc_count = ALLOC.stop();

    assert_eq!(n, size as u64);
    assert_eq!(sink.bytes_written, size as u64);
    let observed_peak = sink.peak_delta.max(peak_delta.load(Ordering::Relaxed));
    assert!(
        observed_peak < 256 * 1024,
        "peak heap allocation delta {observed_peak} bytes must stay below 256 KiB"
    );
}

#[test]
fn read_verified_into_rejects_mid_pass_byte_flip() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(4641, clock);
    let ns = NamespaceId::new(3);
    let ks = KeyScopeId::new(4);
    let size = 256 * 1024usize;
    let payload = vec![0x5a; size];

    let store = ContentAddressedBlobStore::open(disk.dir("blobs"));
    let blob_ref = store.put_bytes(ns, ks, 7, &payload).unwrap();
    let scope_dir = format!(
        "blobs/{}",
        ContentAddressedBlobStore::scope_dir_name(ns, ks)
    );
    let file_name = ContentAddressedBlobStore::blob_file_name(&blob_ref.hash, blob_ref.key_gen);

    let mut sink = FlipAfterFirstWriteSink {
        disk: disk.clone(),
        scope_dir,
        file_name,
        flipped: AtomicBool::new(false),
    };
    let err = store.read_verified_into(&blob_ref, &mut sink).unwrap_err();
    assert!(
        matches!(err, OffWalBlobError::HashMismatch { .. }),
        "expected HashMismatch, got {err:?}"
    );
}
