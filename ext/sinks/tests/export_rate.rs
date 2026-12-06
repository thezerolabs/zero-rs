//! Sync-count proof and timing-ledger export measurement harness for
//! [`JsonlSink`] and [`Shared`].
//!
//! Timed measurements are driven via environment variables on reference
//! hardware (`ZR_EXPORT_RECORDS`, `ZR_EXPORT_BATCH`, `ZR_EXPORT_PARTITIONS`,
//! `ZR_EXPORT_PER_PARTITION`). Defaults are small so normal test runs finish
//! in milliseconds.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use zero_rs_sinks::{JsonlConfig, JsonlSink, Shared};
use zr_core::{Committed, Lsn, PartitionId, Sink, Timestamp};
use zr_io::{Dir, Faults, File, Pending, SimClock, SimDisk, StdDir, StdOptions, SyncMode};

struct CountingFile {
    inner: Box<dyn File>,
    syncs: Arc<AtomicU64>,
}

impl File for CountingFile {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn begin_write_sync(&mut self, offset: u64, data: Vec<u8>) -> io::Result<()> {
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.inner.begin_write_sync(offset, data)
    }

    fn poll_write_sync(&mut self) -> Option<(Vec<u8>, io::Result<()>)> {
        self.inner.poll_write_sync()
    }
}

struct CountingDir {
    inner: Arc<dyn Dir>,
    file_syncs: Arc<AtomicU64>,
}

impl Dir for CountingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CountingFile {
            inner: self.inner.open(name)?,
            syncs: self.file_syncs.clone(),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CountingFile {
            inner: self.inner.create(name)?,
            syncs: self.file_syncs.clone(),
        }))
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
        Ok(Arc::new(CountingDir {
            inner: self.inner.subdir(name)?,
            file_syncs: self.file_syncs.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn deliver_batches(sink: &mut dyn Sink, partition: PartitionId, total: u64, batch_size: usize) {
    let key = b"account-1";
    let fact = b"deposited 5";
    let mut lsn = 1u64;
    let mut batch = Vec::with_capacity(batch_size);
    while lsn <= total {
        batch.clear();
        let end = (lsn + batch_size as u64 - 1).min(total);
        for cur in lsn..=end {
            batch.push(Committed {
                partition,
                lsn: Lsn(cur),
                at: Timestamp(1_764_460_800_000_000_000 + cur),
                key,
                facts: vec![fact],
            });
        }
        sink.deliver(&batch).unwrap();
        lsn = end + 1;
    }
}

#[test]
fn jsonl_sink_syncs_once_per_delivery_and_scales_with_batch_bound() {
    let total = 2048u64;
    for batch_size in [512usize, 2048usize] {
        let disk = SimDisk::new(7, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let syncs = Arc::new(AtomicU64::new(0));
        let dir: Arc<dyn Dir> = Arc::new(CountingDir {
            inner: disk.dir("export"),
            file_syncs: syncs.clone(),
        });
        let mut sink = JsonlSink::open_in(dir, JsonlConfig::new("export")).unwrap();
        let after_open = syncs.load(Ordering::Relaxed);
        deliver_batches(&mut sink, 0, total, batch_size);
        let delivery_syncs = syncs.load(Ordering::Relaxed) - after_open;
        assert_eq!(delivery_syncs, total.div_ceil(batch_size as u64));
        assert_eq!(sink.position(0).unwrap(), Lsn(total));
    }
}

#[test]
fn jsonl_sink_export_rate_is_measured() {
    let records_per_part = env_u64("ZR_EXPORT_RECORDS", 512);
    let batch_size = env_u64("ZR_EXPORT_BATCH", 512).max(1) as usize;
    let partitions = env_u64("ZR_EXPORT_PARTITIONS", 2).max(1) as u32;
    let per_partition = env_u64("ZR_EXPORT_PER_PARTITION", 0) == 1;

    let root = std::env::temp_dir().join(format!(
        "zr-jsonl-export-rate-{}-{}",
        std::process::id(),
        per_partition as u8
    ));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        sync: SyncMode::Full,
        uring: false,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, opts).unwrap();
    let started = Instant::now();
    if per_partition {
        let mut handles = Vec::new();
        for p in 0..partitions {
            let mut cfg = JsonlConfig::new(root.join(format!("p{p}")));
            cfg.name = format!("facts-p{p}");
            let sub = dir.subdir(&format!("p{p}")).unwrap();
            let mut sink = JsonlSink::open_in(sub, cfg).unwrap();
            handles.push(std::thread::spawn(move || {
                deliver_batches(&mut sink, p, records_per_part, batch_size);
                sink.position(p).unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), Lsn(records_per_part));
        }
    } else {
        let shared = Shared::new(JsonlSink::open_in(dir, JsonlConfig::new(&root)).unwrap());
        let mut handles = Vec::new();
        for p in 0..partitions {
            let mut clone = shared.clone();
            handles.push(std::thread::spawn(move || {
                deliver_batches(&mut clone, p, records_per_part, batch_size);
                clone.position(p).unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), Lsn(records_per_part));
        }
    }
    let elapsed = started.elapsed();
    let total = records_per_part * u64::from(partitions);
    let mode = if per_partition {
        "per-partition"
    } else {
        "shared-file"
    };
    println!(
        "jsonl export ({mode}): partitions={partitions}, batch={batch_size}, total={total}, \
         elapsed={elapsed:?}, rate={:.0} rec/s",
        total as f64 / elapsed.as_secs_f64().max(1e-9),
    );
    let _ = std::fs::remove_dir_all(&root);
}
