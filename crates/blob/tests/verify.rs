//! Read-only verification of content-addressed blob stores (shared and
//! tenant-keyed), staged blobs, and pin/sweep marks.

#![forbid(unsafe_code)]

use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, verify_blobs};
use zr_core::{BlobStore, Lsn, Timestamp};
use zr_io::{ReadOnlyDir, SimClock, SimDisk};

fn sim(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

#[test]
fn verifies_clean_blobs_without_creating_missing_shards() {
    let disk = sim(1);
    let mut store = FileBlobStore::open(disk.dir("blobs"), BlobConfig::default()).unwrap();
    let id1 = store.begin().unwrap();
    store.write(id1, b"hello world").unwrap();
    let b1 = store.finish(id1).unwrap();

    // Multi-chunk blob (> 2 * 64 KiB) to exercise streaming chunk checks.
    let big: Vec<u8> = (0..150_000usize).map(|i| (i * 31) as u8).collect();
    let id2 = store.begin().unwrap();
    store.write(id2, &big).unwrap();
    let b2 = store.finish(id2).unwrap();

    // Staged blob (retained), expired staged blob (swept to write swept.time), pinned mark.
    let id3 = store.begin().unwrap();
    store.write(id3, b"staged-bytes").unwrap();
    let _ = store.finish_staged(id3, Timestamp(9_000)).unwrap();
    let id4 = store.begin().unwrap();
    store.write(id4, b"expired-staged").unwrap();
    let _ = store.finish_staged(id4, Timestamp(50)).unwrap();
    store.save_pinned(0, Lsn(42)).unwrap();
    assert_eq!(store.sweep(Timestamp(100), 16).unwrap(), 1);
    drop(store);

    let ro = ReadOnlyDir::wrap(disk.dir("blobs"));
    let report = verify_blobs(&*ro, false).unwrap();
    assert!(report.is_clean(), "{:?}", report.findings);
    assert_eq!(report.blobs_checked, 2);
    assert_eq!(report.staged_checked, 1);
    assert_eq!(report.pinned_marks_checked, 1);
    assert!(report.swept_checked);

    // Corrupt second chunk of the multi-chunk blob.
    let shard = format!("blobs/{}", &b2.hex()[..2]);
    let name = format!("{}-{}.blob", b2.hex(), b2.len);
    assert!(disk.corrupt(&shard, &name, 52 + 65536 + 4 + 100, 0x10));
    let bad = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), false).unwrap();
    assert!(!bad.is_clean());
    assert!(
        bad.findings
            .iter()
            .any(|f| f.file.ends_with(&name) && f.detail.contains("chunk 1")),
        "{:?}",
        bad.findings
    );

    // Restore b2, corrupt b1 header.
    assert!(disk.corrupt(&shard, &name, 52 + 65536 + 4 + 100, 0x10));
    let s1 = format!("blobs/{}", &b1.hex()[..2]);
    let n1 = format!("{}-{}.blob", b1.hex(), b1.len);
    assert!(disk.corrupt(&s1, &n1, 10, 0x01));
    let bad_hdr = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), false).unwrap();
    assert!(bad_hdr.findings.iter().any(|f| f.file.ends_with(&n1)));

    // Corrupt pinned and swept marks, plus leftover temp file.
    assert!(disk.corrupt(&s1, &n1, 10, 0x01));
    assert!(disk.corrupt("blobs", "pinned-0000000000.lsn", 8, 0x01));
    assert!(disk.corrupt("blobs", "swept.time", 8, 0x01));
    let _ = disk
        .dir("blobs")
        .create("write-00000000000000000001.tmp")
        .unwrap();
    let bad_marks = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), false).unwrap();
    assert!(
        bad_marks
            .findings
            .iter()
            .any(|f| f.file == "pinned-0000000000.lsn")
    );
    assert!(bad_marks.findings.iter().any(|f| f.file == "swept.time"));
    assert!(
        bad_marks
            .findings
            .iter()
            .any(|f| f.file == "write-00000000000000000001.tmp")
    );
}

#[test]
fn supports_keyed_blob_store_verification() {
    let disk = sim(2);
    let secret = BlobSecret::new(vec![0x3c; 32]);
    let cfg = BlobConfig {
        scope: BlobScope::TenantKeyed { secret },
        ..BlobConfig::default()
    };
    let mut store = FileBlobStore::open(disk.dir("blobs"), cfg).unwrap();
    let id = store.begin_for(b"tenant-a").unwrap();
    store.write(id, b"secret-tenant-payload").unwrap();
    let _ = store.finish(id).unwrap();
    drop(store);

    // Without `keyed = true`, shared name matching rejects derived tenant filename.
    let shared = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), false).unwrap();
    assert!(!shared.is_clean());

    // With `keyed = true`, header CRC, chunk CRCs, and content SHA-256 all verify cleanly.
    let keyed = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), true).unwrap();
    assert!(keyed.is_clean(), "{:?}", keyed.findings);
    assert_eq!(keyed.blobs_checked, 1);
}

#[test]
fn verify_blobs_reports_a_chunk_altered_with_its_checksum_recomputed() {
    const HEADER: u64 = 52;
    const CHUNK: usize = 65_536;
    let disk = sim(3);
    let mut store = FileBlobStore::open(disk.dir("blobs"), BlobConfig::default()).unwrap();
    let content: Vec<u8> = (0..100_000usize).map(|i| (i * 17) as u8).collect();
    let id = store.begin().unwrap();
    store.write(id, &content).unwrap();
    let blob = store.finish(id).unwrap();
    drop(store);

    let shard = format!("blobs/{}", &blob.hex()[..2]);
    let name = format!("{}-{}.blob", blob.hex(), blob.len);
    let mut file = disk.dir(&shard).open(&name).unwrap();
    let mut header = [0u8; HEADER as usize];
    assert_eq!(file.read_at(0, &mut header).unwrap(), header.len());
    let header_crc = u32::from_le_bytes(header[48..52].try_into().unwrap());
    let chunk1_at = HEADER + CHUNK as u64 + 4;
    let tail_len = content.len() - CHUNK;
    let mut frame = vec![0u8; tail_len + 4];
    assert_eq!(file.read_at(chunk1_at, &mut frame).unwrap(), frame.len());
    frame[7] ^= 0x01;
    let mut crc_input = Vec::with_capacity(12 + tail_len);
    crc_input.extend_from_slice(&header_crc.to_le_bytes());
    crc_input.extend_from_slice(&1u64.to_le_bytes());
    crc_input.extend_from_slice(&frame[..tail_len]);
    let crc = zr_base::crc32c(&crc_input);
    frame[tail_len..].copy_from_slice(&crc.to_le_bytes());
    file.write_at(chunk1_at, &frame).unwrap();
    file.sync().unwrap();
    drop(file);

    let report = verify_blobs(&*ReadOnlyDir::wrap(disk.dir("blobs")), false).unwrap();
    assert!(!report.is_clean());
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert!(report.findings[0].file.ends_with(&name));
    assert_eq!(report.findings[0].offset, HEADER);
    assert!(
        report.findings[0].detail.contains("SHA-256 mismatch"),
        "{:?}",
        report.findings
    );
}
