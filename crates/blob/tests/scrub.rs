//! The scrub of a blob store: every blob file read back, a bounded step at a
//! time, against its header, its chunks' checksums and its SHA-256, on a
//! simulated disk. Damage is reported, never repaired.
//!
//! The tests find chunks in the blob files by the format the crate
//! documents, and damage them there.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore};
use zr_base::{Rng, crc32c};
use zr_core::{BlobRef, BlobStore, Scrub, ScrubDamage, ScrubStep, StoreError, Timestamp};
use zr_io::{Dir, File, IoBuf, Pending, SimClock, SimDisk};

const DIR: &str = "blobs";
/// The number of content bytes that share one checksum in a blob file.
const CHUNK: u64 = 65536;
/// The length of the header of a blob file.
const HEADER: u64 = 52;

fn disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    Rng::new(seed).fill(&mut bytes);
    bytes
}

fn put(store: &mut FileBlobStore, content: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    for piece in content.chunks(10_000) {
        store.write(id, piece).unwrap();
    }
    store.finish(id).unwrap()
}

fn shard_of(blob: &BlobRef) -> String {
    format!("{DIR}/{}", &blob.hex()[..2])
}

fn name_of(blob: &BlobRef) -> String {
    format!("{}-{}.blob", blob.hex(), blob.len)
}

/// How the scrub names the file of a blob: its path below the store's
/// directory.
fn unit_of(blob: &BlobRef) -> String {
    format!("{}/{}", &blob.hex()[..2], name_of(blob))
}

fn file_len(len: u64) -> u64 {
    HEADER + len + 4 * len.div_ceil(CHUNK)
}

/// Where chunk `index` begins in a blob file.
fn chunk_at(index: u64) -> u64 {
    HEADER + index * (CHUNK + 4)
}

fn read_file(disk: &SimDisk, blob: &BlobRef, at: u64, len: usize) -> Vec<u8> {
    let file = disk.dir(&shard_of(blob)).open(&name_of(blob)).unwrap();
    let mut buf = vec![0u8; len];
    assert_eq!(file.read_at(at, &mut buf).unwrap(), len);
    buf
}

fn write_file(disk: &SimDisk, blob: &BlobRef, at: u64, bytes: &[u8]) {
    let mut file = disk.dir(&shard_of(blob)).open(&name_of(blob)).unwrap();
    file.write_at(at, bytes).unwrap();
    file.sync().unwrap();
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// The checksum the format stores after chunk `index` of a blob whose
/// header has the checksum `header_crc`.
fn chunk_crc(header_crc: u32, index: u64, data: &[u8]) -> u32 {
    let mut bytes = Vec::with_capacity(12 + data.len());
    bytes.extend_from_slice(&header_crc.to_le_bytes());
    bytes.extend_from_slice(&index.to_le_bytes());
    bytes.extend_from_slice(data);
    crc32c(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Steps `scrub` until it ends a pass, at most `max` steps, and gathers what
/// it found.
fn pass(scrub: &mut dyn Scrub, max_bytes: u64, max: usize) -> (ScrubStep, Vec<ScrubDamage>) {
    let mut total = ScrubStep::default();
    let mut damage = Vec::new();
    for _ in 0..max {
        let step = scrub.step(max_bytes);
        total.checked += step.checked;
        total.skipped += step.skipped;
        damage.extend(step.damage);
        if step.passed {
            total.passed = true;
            return (total, damage);
        }
    }
    panic!("no pass ended in {max} steps: {total:?} {damage:?}");
}

#[test]
fn a_bit_flipped_in_a_chunk_is_found_with_its_file_its_offset_and_both_checksums() {
    let disk = disk(1);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let blob = put(&mut store, &pattern(150_000, 1));
    put(&mut store, &pattern(1_000, 2));
    let header_crc = u32_at(&read_file(&disk, &blob, 0, HEADER as usize), 48);
    assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), chunk_at(1) + 100, 0x08));
    let frame = read_file(&disk, &blob, chunk_at(1), CHUNK as usize + 4);
    let stored = u32_at(&frame, CHUNK as usize);
    let found = chunk_crc(header_crc, 1, &frame[..CHUNK as usize]);
    assert_ne!(stored, found);

    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let (total, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: unit_of(&blob),
            offset: chunk_at(1),
            why: "chunk 1 fails its checksum".to_string(),
            expected: format!("{stored:08x}"),
            found: format!("{found:08x}"),
        }],
        "{total:?}"
    );
    assert_eq!(total.skipped, 0);
    // Found once: the next pass reports nothing new.
    let (_, again) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(again, []);
    // The scrub repaired nothing.
    let after = read_file(&disk, &blob, chunk_at(1), CHUNK as usize + 4);
    assert_eq!(after, frame);
}

#[test]
fn a_blob_whose_chunks_are_whole_but_whose_content_hashes_to_another_name_is_found() {
    let disk = disk(2);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let content = pattern(100_000, 3);
    let blob = put(&mut store, &content);
    // A byte of the second chunk changed, and its checksum made good again:
    // only the hash of the whole content can tell.
    let header_crc = u32_at(&read_file(&disk, &blob, 0, HEADER as usize), 48);
    let size = (content.len() as u64 - CHUNK) as usize;
    let mut frame = read_file(&disk, &blob, chunk_at(1), size + 4);
    frame[7] ^= 0x01;
    let crc = chunk_crc(header_crc, 1, &frame[..size]);
    frame[size..].copy_from_slice(&crc.to_le_bytes());
    write_file(&disk, &blob, chunk_at(1), &frame);
    let mut changed = content.clone();
    changed[CHUNK as usize + 7] ^= 0x01;

    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: unit_of(&blob),
            offset: HEADER,
            why: "the content does not hash to its name".to_string(),
            expected: hex(&blob.hash),
            found: hex(&Sha256::digest(&changed)),
        }]
    );
}

#[test]
fn a_chunk_altered_with_its_checksum_fails_load_with_verify_on_read_and_is_found_by_scrub_without_it()
 {
    assert!(!BlobConfig::default().verify_on_read);
    let disk = disk(10);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let content = pattern(100_000, 31);
    let blob = put(&mut store, &content);
    drop(store);

    let header_crc = u32_at(&read_file(&disk, &blob, 0, HEADER as usize), 48);
    let size = (content.len() as u64 - CHUNK) as usize;
    let mut frame = read_file(&disk, &blob, chunk_at(1), size + 4);
    frame[7] ^= 0x01;
    let crc = chunk_crc(header_crc, 1, &frame[..size]);
    frame[size..].copy_from_slice(&crc.to_le_bytes());
    write_file(&disk, &blob, chunk_at(1), &frame);
    let mut changed = content;
    changed[CHUNK as usize + 7] ^= 0x01;

    // With `verify_on_read` on, loading fails before returning even a byte of
    // the untouched first chunk.
    let verifying = FileBlobStore::open(
        disk.dir(DIR),
        BlobConfig {
            verify_on_read: true,
            ..BlobConfig::default()
        },
    )
    .unwrap();
    let mut byte = [0u8; 1];
    assert!(matches!(
        verifying.read(&blob, 0, &mut byte),
        Err(StoreError::Corrupt(_))
    ));
    drop(verifying);

    // With `verify_on_read` off (the default), reading serves the altered
    // chunk whose CRC-32C matches, while the scrub still reports the hash
    // mismatch.
    let unchecked = FileBlobStore::open(
        disk.dir(DIR),
        BlobConfig {
            verify_on_read: false,
            ..BlobConfig::default()
        },
    )
    .unwrap();
    let mut got = vec![0u8; size];
    assert_eq!(unchecked.read(&blob, CHUNK, &mut got).unwrap(), size);
    assert_eq!(got, changed[CHUNK as usize..]);

    let mut scrub = unchecked
        .scrubber()
        .expect("a store of files has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: unit_of(&blob),
            offset: HEADER,
            why: "the content does not hash to its name".to_string(),
            expected: hex(&blob.hash),
            found: hex(&Sha256::digest(&changed)),
        }]
    );
}

#[test]
fn a_tenant_keyed_blob_altered_with_its_checksum_fails_load_with_verify_on_read_and_is_found_by_scrub()
 {
    let disk = disk(11);
    let base_config = BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([11u8; 32]),
        },
        verify_on_read: false,
        ..BlobConfig::default()
    };
    let mut store = FileBlobStore::open(disk.dir(DIR), base_config.clone()).unwrap();
    let content = pattern(100_000, 32);
    let id = store.begin_for(b"tenant-a").unwrap();
    store.write(id, &content).unwrap();
    let blob = store.finish(id).unwrap();
    drop(store);

    let header_crc = u32_at(&read_file(&disk, &blob, 0, HEADER as usize), 48);
    let size = (content.len() as u64 - CHUNK) as usize;
    let mut frame = read_file(&disk, &blob, chunk_at(1), size + 4);
    frame[7] ^= 0x01;
    let crc = chunk_crc(header_crc, 1, &frame[..size]);
    frame[size..].copy_from_slice(&crc.to_le_bytes());
    write_file(&disk, &blob, chunk_at(1), &frame);
    let mut changed = content.clone();
    changed[CHUNK as usize + 7] ^= 0x01;

    let verifying = FileBlobStore::open(
        disk.dir(DIR),
        BlobConfig {
            verify_on_read: true,
            ..base_config.clone()
        },
    )
    .unwrap();
    let mut byte = [0u8; 1];
    assert!(matches!(
        verifying.read_for(b"tenant-a", &blob, 0, &mut byte),
        Err(StoreError::Corrupt(_))
    ));
    drop(verifying);

    let unchecked = FileBlobStore::open(disk.dir(DIR), base_config).unwrap();
    let mut got = vec![0u8; size];
    assert_eq!(
        unchecked
            .read_for(b"tenant-a", &blob, CHUNK, &mut got)
            .unwrap(),
        size
    );
    assert_eq!(got, changed[CHUNK as usize..]);

    let mut scrub = unchecked
        .scrubber()
        .expect("a store of files has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: unit_of(&blob),
            offset: HEADER,
            why: "the content does not hash to its name".to_string(),
            expected: hex(&Sha256::digest(&content)),
            found: hex(&Sha256::digest(&changed)),
        }]
    );
}

#[test]
fn a_blob_file_copied_under_another_blobs_name_is_found_by_its_header() {
    let disk = disk(3);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let one = put(&mut store, &pattern(5_000, 4));
    let other = put(&mut store, &pattern(5_000, 5));
    let whole = read_file(&disk, &one, 0, file_len(5_000) as usize);
    let replaced = read_file(&disk, &other, 0, HEADER as usize);
    write_file(&disk, &other, 0, &whole);

    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: unit_of(&other),
            offset: 0,
            why: "the header does not match the file's name".to_string(),
            expected: hex(&replaced),
            found: hex(&whole[..HEADER as usize]),
        }]
    );
}

#[test]
fn a_blob_file_of_the_wrong_length_is_found() {
    let disk = disk(4);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let blob = put(&mut store, &pattern(70_000, 6));
    let mut file = disk.dir(&shard_of(&blob)).open(&name_of(&blob)).unwrap();
    file.set_len(file_len(70_000) - 3).unwrap();
    file.sync().unwrap();
    drop(file);
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage.len(), 1, "{damage:?}");
    assert_eq!(damage[0].unit, unit_of(&blob));
    assert!(damage[0].why.contains("shorter"), "{damage:?}");
}

#[test]
fn a_store_that_is_whole_passes_its_scrub_reading_each_blob_file_once_and_nothing_else() {
    let disk = disk(5);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let lens = [0usize, 1, 65_535, 65_536, 65_537, 200_000, 3_000];
    let mut total = 0;
    let mut blobs = Vec::new();
    for (seed, len) in lens.iter().enumerate() {
        blobs.push(put(&mut store, &pattern(*len, 10 + seed as u64)));
        total += file_len(*len as u64);
    }
    // A staged blob, and files that are not blobs, are not read.
    let id = store.begin().unwrap();
    store.write(id, &pattern(9_000, 99)).unwrap();
    store.finish_staged(id, Timestamp(1 << 40)).unwrap();
    let shard = disk.dir(&shard_of(&blobs[0]));
    shard.create("incoming.tmp").unwrap();
    let mut stray = shard.create("not-a-blob.blob").unwrap();
    stray.write_at(0, b"anything").unwrap();
    drop(stray);

    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    for _ in 0..3 {
        let (pass, damage) = pass(&mut *scrub, 1 << 20, 1_000);
        assert_eq!(damage, []);
        assert_eq!(pass.skipped, 0);
        assert_eq!(pass.checked, total, "{pass:?}");
    }
}

#[test]
fn a_damaged_blob_replaced_while_the_scrub_reads_it_is_skipped_and_is_not_damage() {
    let disk = disk(6);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let content = pattern(200_000, 7);
    let blob = put(&mut store, &content);
    assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), chunk_at(2) + 5, 0x20));
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    // Into the blob, short of the damage.
    let first = scrub.step(1);
    assert!(!first.passed && first.damage.is_none(), "{first:?}");
    assert!(first.checked < chunk_at(2), "{first:?}");
    // The same content put again finds the damaged copy and replaces it.
    assert_eq!(put(&mut store, &content), blob);
    let (rest, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, [], "{rest:?}");
    assert_eq!(rest.skipped, 1, "{rest:?}");
    // The new copy is whole.
    let (next, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
    assert_eq!(next.checked, file_len(200_000));
}

#[test]
fn a_damaged_blob_removed_while_the_scrub_reads_it_is_skipped_and_is_not_damage() {
    let disk = disk(7);
    let mut store = FileBlobStore::new(disk.dir(DIR)).unwrap();
    let blob = put(&mut store, &pattern(200_000, 8));
    assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), chunk_at(2) + 5, 0x20));
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let first = scrub.step(1);
    assert!(!first.passed && first.damage.is_none(), "{first:?}");
    disk.dir(&shard_of(&blob)).remove(&name_of(&blob)).unwrap();
    let (rest, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, [], "{rest:?}");
    assert_eq!(rest.skipped, 1, "{rest:?}");
}

#[test]
fn a_tenant_keyed_store_has_its_chunks_and_its_hashes_checked_too() {
    let disk = disk(8);
    let config = BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([7u8; 32]),
        },
        ..BlobConfig::default()
    };
    let mut store = FileBlobStore::open(disk.dir(DIR), config).unwrap();
    let id = store.begin_for(b"tenant-a").unwrap();
    store.write(id, &pattern(100_000, 9)).unwrap();
    let blob = store.finish(id).unwrap();
    let id = store.begin_for(b"tenant-b").unwrap();
    store.write(id, &pattern(10_000, 10)).unwrap();
    store.finish(id).unwrap();
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let (whole, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
    assert_eq!(whole.checked, file_len(100_000) + file_len(10_000));
    assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), chunk_at(0) + 9, 0x02));
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage.len(), 1, "{damage:?}");
    assert_eq!(damage[0].unit, unit_of(&blob));
    assert_eq!(damage[0].offset, chunk_at(0));
    assert_eq!(damage[0].why, "chunk 0 fails its checksum");
}

/// A directory whose files count the bytes read from them.
struct Counting {
    inner: Arc<dyn Dir>,
    read: Arc<AtomicU64>,
}

impl Counting {
    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CountingFile {
            inner,
            read: self.read.clone(),
        })
    }
}

impl Dir for Counting {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(Counting {
            inner: self.inner.subdir(name)?,
            read: self.read.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct CountingFile {
    inner: Box<dyn File>,
    read: Arc<AtomicU64>,
}

impl File for CountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        self.read.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[test]
fn a_step_reads_and_checks_at_most_its_bytes_and_one_chunk_more() {
    const STEP: u64 = 100 << 10;
    let disk = disk(9);
    let read = Arc::new(AtomicU64::new(0));
    let dir: Arc<dyn Dir> = Arc::new(Counting {
        inner: disk.dir(DIR),
        read: read.clone(),
    });
    let mut store = FileBlobStore::new(dir).unwrap();
    let mut total = 0;
    for seed in 0..12u64 {
        let len = 1_000 + seed as usize * 90_000;
        put(&mut store, &pattern(len, 20 + seed));
        total += file_len(len as u64);
    }
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let mut steps = 0;
    let mut checked = 0;
    loop {
        read.store(0, Ordering::SeqCst);
        let step = scrub.step(STEP);
        let bytes = read.load(Ordering::SeqCst);
        assert_eq!(step.damage, None);
        // Up to the bound, and the chunk that took it there with its
        // checksum and, if it began the blob, the blob's header.
        assert!(step.checked <= STEP + CHUNK + 4 + HEADER, "{step:?}");
        assert!(bytes <= step.checked, "{bytes} read for {step:?}");
        checked += step.checked;
        steps += 1;
        if step.passed {
            break;
        }
        assert!(steps < 1_000);
    }
    assert_eq!(checked, total);
    assert!(
        steps as u64 >= total / (STEP + CHUNK + 4 + HEADER),
        "{steps}"
    );
}
