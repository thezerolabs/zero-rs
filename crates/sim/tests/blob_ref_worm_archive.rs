//! Deterministic simulation tests for off-WAL content-addressed [`BlobRef`]
//! storage and sealed WAL segment WORM archival with point-in-time recovery
//! and disaster-recovery replay.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_base::{Entropy, KeyScopeId, NamespaceId, SimRng};
use zr_blob::{
    BlobRef, ContentAddressedBlobStore, OFF_WAL_BLOB_HEADER_LEN, OffWalBlobError, OffWalBlobSink,
    OffWalBlobSource,
};
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};
use zr_wal::{
    ArchiveHookError, ArchiveReplayError, DirWormArchive, LogSecret, SEALED_ENVELOPE_HEADER_LEN,
    SealedWalSegment, Wal, WalArchiveCallback, WalConfig, WormArchiveSink,
    replay_archived_segments, replay_archived_segments_up_to,
};

/// Appends one batch of records to `wal` and drives `clock` until durable.
fn append_durable(wal: &mut Wal, clock: &SimClock, payloads: &[&[u8]]) -> Result<Lsn, LogError> {
    let mut records = Records::new();
    for payload in payloads {
        records.push(payload);
    }
    wal.begin_append(&records)?;
    loop {
        if let Some(outcome) = wal.poll_append() {
            return outcome;
        }
        clock.advance(25_000);
    }
}

/// Encodes a compact WAL metadata record containing a logical key, a monotonic
/// mutation sequence, and a fixed-size 76-byte [`BlobRef`].
fn encode_wal_blob_mutation(key: &str, op_seq: u64, blob_ref: &BlobRef) -> Vec<u8> {
    let key_bytes = key.as_bytes();
    let mut out = Vec::with_capacity(2 + key_bytes.len() + 8 + BlobRef::ENCODED_LEN);
    out.extend_from_slice(&(key_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(key_bytes);
    out.extend_from_slice(&op_seq.to_be_bytes());
    blob_ref.encode_into(&mut out);
    out
}

/// Decodes a compact WAL metadata record produced by [`encode_wal_blob_mutation`].
fn decode_wal_blob_mutation(bytes: &[u8]) -> (String, u64, BlobRef) {
    assert!(bytes.len() >= 2 + 8 + BlobRef::ENCODED_LEN);
    let key_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let key = std::str::from_utf8(&bytes[2..2 + key_len])
        .expect("utf-8 logical key")
        .to_string();
    let seq_start = 2 + key_len;
    let op_seq = u64::from_be_bytes(bytes[seq_start..seq_start + 8].try_into().expect("8 bytes"));
    let blob_ref = BlobRef::decode(&bytes[seq_start + 8..]).expect("valid 76-byte BlobRef");
    (key, op_seq, blob_ref)
}

#[test]
fn off_wal_blob_ref_encoding_dedup_and_streaming_round_trip() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(101, clock);
    let store = ContentAddressedBlobStore::open(disk.dir("blobs"));
    let rng = SimRng::new(0x155_0001);

    let ns = NamespaceId::generate(&rng).unwrap();
    let scope = KeyScopeId::generate(&rng).unwrap();

    // Multi-chunk payload spanning several 64 KiB streaming buffers.
    let mut large_payload = vec![0u8; 210_000];
    rng.fill_bytes(&mut large_payload).unwrap();

    let mut reader = io::Cursor::new(large_payload.as_slice());
    let ref1 = store.put_stream(ns, scope, 1, &mut reader).unwrap();
    assert_eq!(ref1.size, large_payload.len() as u64);
    assert_eq!(ref1.namespace_id, ns);
    assert_eq!(ref1.key_scope, scope);
    assert_eq!(ref1.key_gen, 1);

    // Fixed-size 76-byte binary encoding round-trips cleanly.
    let encoded = ref1.encode();
    assert_eq!(encoded.len(), BlobRef::ENCODED_LEN);
    assert_eq!(encoded.len(), 76);
    assert_eq!(BlobRef::decode(&encoded).unwrap(), ref1);
    assert!(matches!(
        BlobRef::decode(&encoded[..75]),
        Err(OffWalBlobError::InvalidEncoding {
            expected: 76,
            actual: 75
        })
    ));

    // Re-putting identical content in the same (namespace, scope, key_gen)
    // deduplicates to the exact same BlobRef and single on-disk file.
    let ref2 = store.put_bytes(ns, scope, 1, &large_payload).unwrap();
    assert_eq!(ref1, ref2);
    let scope_dir_path = format!(
        "blobs/{}",
        ContentAddressedBlobStore::scope_dir_name(ns, scope)
    );
    let durable_files = disk.durable_names(&scope_dir_path);
    assert_eq!(durable_files.len(), 1);
    assert_eq!(
        durable_files[0],
        ContentAddressedBlobStore::blob_file_name(&ref1.hash, 1)
    );

    // Verified read reproduces every byte; streaming write-into matches too.
    assert_eq!(store.get_verified(&ref1).unwrap(), large_payload);
    let mut sink_buf = Vec::new();
    let streamed = store.read_verified_into(&ref1, &mut sink_buf).unwrap();
    assert_eq!(streamed, large_payload.len() as u64);
    assert_eq!(sink_buf, large_payload);

    // Different key generation keeps an isolated entry for key rotation.
    let ref_gen2 = store.put_bytes(ns, scope, 2, &large_payload).unwrap();
    assert_eq!(ref_gen2.hash, ref1.hash);
    assert_eq!(ref_gen2.key_gen, 2);
    assert_ne!(ref_gen2, ref1);
    assert_eq!(disk.durable_names(&scope_dir_path).len(), 2);
    assert_eq!(store.get_verified(&ref_gen2).unwrap(), large_payload);

    // Empty 0-byte blob is also content-addressed and verified cleanly.
    let empty_ref = store.put_bytes(ns, scope, 1, b"").unwrap();
    assert_eq!(empty_ref.size, 0);
    assert_eq!(store.get_verified(&empty_ref).unwrap(), Vec::<u8>::new());
}

#[test]
fn off_wal_blob_ref_cross_namespace_and_scope_isolation() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(102, clock);
    let store = ContentAddressedBlobStore::open(disk.dir("blobs"));

    let ns_a = NamespaceId::new(1);
    let ns_b = NamespaceId::new(2);
    let scope_1 = KeyScopeId::new(10);
    let scope_2 = KeyScopeId::new(20);
    let payload = b"confidential-tenant-payload-never-shared-across-namespaces";

    let ref_a1 = store.put_bytes(ns_a, scope_1, 5, payload).unwrap();
    let ref_b1 = store.put_bytes(ns_b, scope_1, 5, payload).unwrap();
    let ref_a2 = store.put_bytes(ns_a, scope_2, 5, payload).unwrap();

    assert_eq!(ref_a1.hash, ref_b1.hash);
    assert_ne!(ref_a1.namespace_id, ref_b1.namespace_id);
    assert_ne!(ref_a1.key_scope, ref_a2.key_scope);

    // Scoped lookup rejects cross-namespace and cross-scope references.
    assert!(matches!(
        store.get_verified_in(ns_b, scope_1, &ref_a1),
        Err(OffWalBlobError::NamespaceMismatch {
            expected,
            actual,
        }) if expected == ns_b && actual == ns_a
    ));
    assert!(matches!(
        store.get_verified_in(ns_a, scope_2, &ref_a1),
        Err(OffWalBlobError::KeyScopeMismatch {
            expected,
            actual,
        }) if expected == scope_2 && actual == scope_1
    ));

    // A fabricated BlobRef for a namespace that never stored the blob is NotFound.
    let ns_c = NamespaceId::new(3);
    let mut forged_ns = ref_a1;
    forged_ns.namespace_id = ns_c;
    assert!(!store.contains(&forged_ns).unwrap());
    assert!(matches!(
        store.get_verified(&forged_ns),
        Err(OffWalBlobError::NotFound(_))
    ));

    // Simulate an on-disk cross-namespace file swap: copy ns_a's raw blob file
    // into ns_c's directory under the expected filename. The self-describing
    // envelope header must reject it with NamespaceMismatch!
    let src_dir = format!(
        "blobs/{}",
        ContentAddressedBlobStore::scope_dir_name(ns_a, scope_1)
    );
    let fname = ContentAddressedBlobStore::blob_file_name(&ref_a1.hash, ref_a1.key_gen);
    let raw_bytes = disk.read_file(&src_dir, &fname).expect("stored blob file");
    let root = disk.dir("blobs");
    let dst_dir_name = ContentAddressedBlobStore::scope_dir_name(ns_c, scope_1);
    let dst_dir = root.subdir(&dst_dir_name).unwrap();
    root.sync().unwrap();
    let mut swapped = dst_dir.create(&fname).unwrap();
    swapped.write_at(0, &raw_bytes).unwrap();
    swapped.sync().unwrap();
    dst_dir.sync().unwrap();

    assert!(matches!(
        store.get_verified(&forged_ns),
        Err(OffWalBlobError::NamespaceMismatch {
            expected,
            actual,
        }) if expected == ns_c && actual == ns_a
    ));

    // Tampered size field in BlobRef must be rejected with SizeMismatch.
    let mut wrong_size = ref_a1;
    wrong_size.size += 16;
    assert!(matches!(
        store.get_verified(&wrong_size),
        Err(OffWalBlobError::SizeMismatch { .. })
    ));

    // Copying a key_gen=5 file under key_gen=6 filename must be rejected with KeyGenMismatch.
    let gen6_name = ContentAddressedBlobStore::blob_file_name(&ref_a1.hash, 6);
    let src_dir_handle = root
        .open_subdir(&ContentAddressedBlobStore::scope_dir_name(ns_a, scope_1))
        .unwrap()
        .unwrap();
    let mut gen6_file = src_dir_handle.create(&gen6_name).unwrap();
    gen6_file.write_at(0, &raw_bytes).unwrap();
    gen6_file.sync().unwrap();
    src_dir_handle.sync().unwrap();
    let mut ref_gen6 = ref_a1;
    ref_gen6.key_gen = 6;
    assert!(matches!(
        store.get_verified(&ref_gen6),
        Err(OffWalBlobError::KeyGenMismatch {
            expected: 6,
            actual: 5
        })
    ));
}

#[test]
fn off_wal_blob_ref_bit_rot_and_truncation_detection() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(103, clock);
    let store = ContentAddressedBlobStore::open(disk.dir("blobs"));
    let ns = NamespaceId::new(99);
    let scope = KeyScopeId::new(77);

    let payload: Vec<u8> = (0..90_000u32).map(|i| ((i * 31) & 0xff) as u8).collect();
    let blob_ref = store.put_bytes(ns, scope, 1, &payload).unwrap();
    let scope_dir = format!(
        "blobs/{}",
        ContentAddressedBlobStore::scope_dir_name(ns, scope)
    );
    let fname = ContentAddressedBlobStore::blob_file_name(&blob_ref.hash, blob_ref.key_gen);

    // 1. Silent single-bit flip in the payload -> HashMismatch.
    assert!(disk.corrupt(
        &scope_dir,
        &fname,
        OFF_WAL_BLOB_HEADER_LEN as u64 + 4096,
        0x01
    ));
    assert!(matches!(
        store.get_verified(&blob_ref),
        Err(OffWalBlobError::HashMismatch { .. })
    ));

    // Re-putting identical content self-heals the corrupted file atomically.
    let healed = store.put_bytes(ns, scope, 1, &payload).unwrap();
    assert_eq!(healed, blob_ref);
    assert_eq!(store.get_verified(&blob_ref).unwrap(), payload);

    // 2. Silent single-bit flip in the envelope header -> CorruptEnvelope.
    assert!(disk.corrupt(&scope_dir, &fname, 12, 0x80));
    assert!(matches!(
        store.get_verified(&blob_ref),
        Err(OffWalBlobError::CorruptEnvelope { .. })
    ));

    // Heal again, then truncate the file on disk -> SizeMismatch.
    store.put_bytes(ns, scope, 1, &payload).unwrap();
    let dir_handle = disk
        .dir("blobs")
        .open_subdir(&ContentAddressedBlobStore::scope_dir_name(ns, scope))
        .unwrap()
        .unwrap();
    let mut f = dir_handle.open(&fname).unwrap();
    f.set_len(OFF_WAL_BLOB_HEADER_LEN as u64 + 100).unwrap();
    f.sync().unwrap();
    drop(f);
    assert!(matches!(
        store.get_verified(&blob_ref),
        Err(OffWalBlobError::SizeMismatch {
            expected,
            actual: 100
        }) if expected == payload.len() as u64
    ));
}

#[test]
fn worm_archive_immutability_and_tamper_rejection() {
    let clock = SimClock::new(0);
    let disk_a = SimDisk::new(201, clock.clone());
    let disk_b = SimDisk::new(202, clock.clone());
    let worm_disk = SimDisk::new(203, clock.clone());

    let dir_sink = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm")));
    let mem_sink = Arc::new(WormArchiveSink::in_memory());

    // Produce two full segments from WAL A.
    let mut wal_a = Wal::open_with_secret(
        disk_a.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
        LogSecret::new(0xaaaa_bbbb_cccc_dddd),
    )
    .unwrap()
    .with_archive_callback(dir_sink.clone());

    for i in 0u8..16 {
        append_durable(&mut wal_a, &clock, &[&[i; 600]]).unwrap();
    }
    assert!(wal_a.segments() >= 3);
    wal_a.archive_active_segment().unwrap();

    let segs_a = dir_sink.all_segments().unwrap();
    assert!(segs_a.len() >= 3);
    for seg in &segs_a {
        // Mirror into in-memory sink and confirm idempotent byte-identical retry.
        mem_sink.on_segment_sealed(seg.clone()).unwrap();
        mem_sink.on_segment_sealed(seg.clone()).unwrap();
        dir_sink.on_segment_sealed(seg.clone()).unwrap();
    }

    // Produce a distinct stream with the same secret from WAL B so segment 1
    // conflicts on WORM overwrite and segment 2 tests cross-segment ChainBreak.
    let sink_b = Arc::new(WormArchiveSink::in_memory());
    let mut wal_b = Wal::open_with_secret(
        disk_b.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
        LogSecret::new(0xaaaa_bbbb_cccc_dddd),
    )
    .unwrap()
    .with_archive_callback(sink_b.clone());
    for i in 0u8..12 {
        append_durable(&mut wal_b, &clock, &[&[0xfe ^ i; 600]]).unwrap();
    }
    wal_b.archive_active_segment().unwrap();
    let segs_b = sink_b.all_segments().unwrap();
    assert!(segs_b.len() >= 2);
    let conflicting_seg1 = segs_b[0].clone();
    assert_eq!(conflicting_seg1.segment_seq, 1);

    // Both WORM sinks must refuse overwriting segment 1 with different content.
    assert!(matches!(
        mem_sink.on_segment_sealed(conflicting_seg1.clone()),
        Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. })
    ));
    assert!(matches!(
        dir_sink.on_segment_sealed(conflicting_seg1),
        Err(ArchiveHookError::WormOverwriteRejected { segment_seq: 1, .. })
    ));

    // Splicing segment 2 from WAL B after segment 1 from WAL A has contiguous
    // sequence numbers (1 -> 2), contiguous LSNs (6 -> 7), and the same log
    // secret, so replay must reject the cross-segment hash-chain break!
    assert_eq!(segs_b[1].segment_seq, 2);
    assert_eq!(segs_b[1].first_lsn, segs_a[0].last_lsn + 1);
    assert!(matches!(
        replay_archived_segments(&[segs_a[0].clone(), segs_b[1].clone()]),
        Err(ArchiveReplayError::ChainBreak { segment_seq: 2, .. })
    ));

    // Original segment 1 must remain intact in both sinks.
    assert_eq!(mem_sink.get(1).unwrap(), segs_a[0]);
    assert_eq!(dir_sink.get(1).unwrap(), segs_a[0]);

    // Submitting a tampered segment must be rejected with IntegrityViolation.
    let mut tampered_submit = segs_a[0].clone();
    tampered_submit.bytes[SEALED_ENVELOPE_HEADER_LEN + 10] ^= 0x10;
    assert!(matches!(
        mem_sink.on_segment_sealed(tampered_submit.clone()),
        Err(ArchiveHookError::IntegrityViolation { segment_seq: 1, .. })
    ));
    assert!(matches!(
        dir_sink.on_segment_sealed(tampered_submit),
        Err(ArchiveHookError::IntegrityViolation { segment_seq: 1, .. })
    ));

    // Replay must reject missing middle segment and out-of-order segments.
    let gap_list = vec![segs_a[0].clone(), segs_a[2].clone()];
    assert!(matches!(
        replay_archived_segments(&gap_list),
        Err(ArchiveReplayError::SequenceGap {
            expected: 2,
            actual: 3
        })
    ));
    let reversed = vec![segs_a[1].clone(), segs_a[0].clone()];
    assert!(matches!(
        replay_archived_segments(&reversed),
        Err(ArchiveReplayError::SequenceGap {
            expected: 3,
            actual: 1
        })
    ));

    // Replay must detect a forged segment whose internal batch payload was
    // altered and re-enveloped (breaking the WAL body CRC-32C).
    let mut forged_raw = segs_a[0].raw_segment_bytes().unwrap().to_vec();
    let tail_byte = forged_raw.len() - 5;
    forged_raw[tail_byte] ^= 0x55;
    let forged_seg = SealedWalSegment::seal(
        segs_a[0].segment_seq,
        segs_a[0].first_lsn,
        segs_a[0].last_lsn,
        &forged_raw,
    )
    .unwrap();
    assert!(matches!(
        replay_archived_segments(&[forged_seg]),
        Err(ArchiveReplayError::CorruptSegment { segment_seq: 1, .. })
    ));

    // Inject silent bit-rot directly into segment 2's `.wseg` file on the WORM disk.
    let seg2_dir = format!("worm/{}", DirWormArchive::scope_dir_name_for(0, 0));
    let seg2_file = DirWormArchive::segment_file_name(2);
    assert!(worm_disk.corrupt(
        &seg2_dir,
        &seg2_file,
        SEALED_ENVELOPE_HEADER_LEN as u64 + 70,
        0x08
    ));
    assert!(matches!(
        dir_sink.get(2),
        Err(ArchiveHookError::IntegrityViolation { segment_seq: 2, .. })
    ));
    assert!(matches!(
        dir_sink.all_segments(),
        Err(ArchiveHookError::IntegrityViolation { segment_seq: 2, .. })
    ));
}

#[test]
fn end_to_end_worm_pitr_dr_with_off_wal_blob_refs() {
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let primary_disk = SimDisk::new(301, clock.clone());
    let blob_disk = SimDisk::new(302, clock.clone());
    let worm_disk = SimDisk::new(303, clock.clone());

    let rng = SimRng::new(0x031_0155);
    let blob_store = Arc::new(ContentAddressedBlobStore::open(blob_disk.dir("blobs")));
    let worm_sink = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm")));

    let secret = LogSecret::new(0xdead_beef_cafe_1234);
    let mut primary_wal = Wal::open_with_secret(
        primary_disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
        secret,
    )
    .unwrap()
    .with_archive_callback(worm_sink.clone());

    let namespaces = [
        NamespaceId::generate(&rng).unwrap(),
        NamespaceId::generate(&rng).unwrap(),
        NamespaceId::generate(&rng).unwrap(),
    ];
    let scopes = [
        KeyScopeId::generate(&rng).unwrap(),
        KeyScopeId::generate(&rng).unwrap(),
    ];

    // Authoritative primary state: key -> (BlobRef, raw large payload).
    let mut primary_state: BTreeMap<String, (BlobRef, Vec<u8>)> = BTreeMap::new();
    let mut pitr_target_lsn: Option<Lsn> = None;
    let mut pitr_snapshot: Option<BTreeMap<String, (BlobRef, Vec<u8>)>> = None;
    let mut total_wal_record_bytes = 0usize;
    let mut total_off_wal_blob_bytes = 0usize;

    for op in 0u64..96 {
        let ns = namespaces[(op as usize) % namespaces.len()];
        let scope = scopes[(op as usize) % scopes.len()];
        let key_gen = ((op / 32) as u32) + 1;
        let logical_key = format!("doc-{:02}", op % 24);

        // Large payload (8 KiB..24 KiB): strictly larger than the 4 KiB WAL
        // segment size so it could never fit inline inside a WAL frame.
        let payload_len = 8192 + ((op as usize % 5) * 4096);
        let mut payload = vec![0u8; payload_len];
        rng.fill_bytes(&mut payload).unwrap();
        total_off_wal_blob_bytes += payload.len();

        let mut reader = io::Cursor::new(payload.as_slice());
        let blob_ref = blob_store
            .put_stream(ns, scope, key_gen, &mut reader)
            .unwrap();

        let wal_record = encode_wal_blob_mutation(&logical_key, op, &blob_ref);
        assert!(wal_record.len() < 128, "WAL record must stay compact");
        total_wal_record_bytes += wal_record.len();

        let lsn = append_durable(&mut primary_wal, &clock, &[&wal_record]).unwrap();
        primary_state.insert(logical_key, (blob_ref, payload));

        // Capture a deterministic mid-history PITR reference point inside
        // segment 2 (after segment 1 has rotated and before later rotations).
        if op == 39 {
            pitr_target_lsn = Some(lsn);
            pitr_snapshot = Some(primary_state.clone());
        }
    }

    assert!(
        total_off_wal_blob_bytes > total_wal_record_bytes * 50,
        "large payloads stayed off-WAL"
    );
    assert!(
        primary_wal.segments() >= 4,
        "workload must span multiple WAL rotations (got {} segments)",
        primary_wal.segments()
    );

    // Every rotated segment was automatically archived by WalArchiveCallback.
    primary_wal.flush_archive().unwrap();
    let rotated_seqs = worm_sink.list_sequences().unwrap();
    assert_eq!(rotated_seqs.len(), primary_wal.segments() - 1);
    for (idx, &seq) in rotated_seqs.iter().enumerate() {
        assert_eq!(seq, (idx as u64) + 1);
    }

    // Seal and archive the final active segment before clean shutdown.
    let final_sealed = primary_wal.archive_active_segment().unwrap().unwrap();
    let final_lsn = primary_wal.last();
    assert_eq!(final_sealed.last_lsn, final_lsn.0);
    primary_wal.close().unwrap();

    // Simulate TOTAL PRIMARY LOSS: drop the primary WAL and wipe primary storage.
    drop(primary_wal);
    primary_disk.wipe("wal");
    assert!(primary_disk.durable_names("wal").is_empty());

    // Stand up a brand-new DR recovery instance on a fresh disk using only the
    // WORM archive directory and the off-WAL content-addressed blob store.
    let dr_clock = SimClock::new(2_000_000_000_000_000_000);
    let dr_disk = SimDisk::new(304, dr_clock.clone());
    let dr_worm = WormArchiveSink::open_dir(worm_disk.dir("worm"));
    let dr_blobs = ContentAddressedBlobStore::open(blob_disk.dir("blobs"));

    let archived_segments = dr_worm.all_segments().unwrap();
    assert!(archived_segments.len() >= 4);
    let replayed = replay_archived_segments(&archived_segments).unwrap();
    assert_eq!(replayed.len(), 96);
    assert_eq!(replayed.first().unwrap().lsn, Lsn(1));
    assert_eq!(replayed.last().unwrap().lsn, final_lsn);

    // Reconstruct both a brand-new recovery WAL and exact full point-in-time state.
    let mut recovery_wal = Wal::open_with_secret(
        dr_disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
        secret,
    )
    .unwrap();
    let mut recovered_state: BTreeMap<String, (BlobRef, Vec<u8>)> = BTreeMap::new();
    for rec in &replayed {
        let new_lsn = append_durable(&mut recovery_wal, &dr_clock, &[&rec.payload]).unwrap();
        assert_eq!(new_lsn, rec.lsn);
        let (key, _op_seq, blob_ref) = decode_wal_blob_mutation(&rec.payload);
        let payload = dr_blobs
            .get_verified_in(blob_ref.namespace_id, blob_ref.key_scope, &blob_ref)
            .unwrap();
        recovered_state.insert(key, (blob_ref, payload));
    }

    // Verify exact bit-for-bit full state reproduction after total primary loss.
    assert_eq!(recovered_state, primary_state);

    // Verify the brand-new recovery WAL replays identically to the archived records.
    let mut wal_check = Vec::new();
    recovery_wal
        .replay(Lsn(1), &mut |lsn, payload| {
            wal_check.push((lsn, payload.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(wal_check.len(), replayed.len());
    for ((lsn, payload), rec) in wal_check.iter().zip(replayed.iter()) {
        assert_eq!(*lsn, rec.lsn);
        assert_eq!(*payload, rec.payload);
    }

    // Point-in-time recovery (PITR) to the earlier mid-run LSN reproduces that
    // exact historical snapshot bit-for-bit.
    let pitr_lsn = pitr_target_lsn.unwrap();
    let pitr_records = replay_archived_segments_up_to(&archived_segments, pitr_lsn).unwrap();
    assert_eq!(pitr_records.last().unwrap().lsn, pitr_lsn);
    let mut pitr_state: BTreeMap<String, (BlobRef, Vec<u8>)> = BTreeMap::new();
    for rec in &pitr_records {
        let (key, _op_seq, blob_ref) = decode_wal_blob_mutation(&rec.payload);
        let payload = dr_blobs
            .get_verified_in(blob_ref.namespace_id, blob_ref.key_scope, &blob_ref)
            .unwrap();
        pitr_state.insert(key, (blob_ref, payload));
    }
    assert_eq!(pitr_state, pitr_snapshot.unwrap());
}

#[test]
fn worm_archive_rotation_with_reused_segments_and_multi_flight() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(401, clock.clone());
    disk.set_write_unit(4096);
    let worm_disk = SimDisk::new(402, clock.clone());
    let worm_sink = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm")));

    let dir = disk.dir("wal").writes_in_flight(4).unwrap();
    let mut wal = Wal::open_with_secret(
        dir,
        WalConfig {
            segment_size: 16_384,
            reuse_segments: 2,
            writes_in_flight: 4,
        },
        LogSecret::new(0x55aa_1234_9988_7766),
    )
    .unwrap()
    .with_archive_callback(worm_sink.clone());

    let mut expected = Vec::new();
    let mut submitted = 0usize;
    let mut next_id = 1u64;

    // Write enough batches to roll through fresh and reused pooled segments
    // with concurrent in-flight writes and 4 KiB padded batches.
    for _ in 0..32 {
        let payload =
            format!("reused-segment-record-{next_id:04}-{}", "x".repeat(900)).into_bytes();
        let mut records = Records::new();
        records.push(&payload);
        loop {
            match wal.begin_append(&records) {
                Ok(()) => {
                    expected.push((Lsn(next_id), payload));
                    next_id += 1;
                    submitted += 1;
                    break;
                }
                Err(LogError::Busy) => loop {
                    if let Some(res) = wal.poll_append() {
                        res.unwrap();
                        submitted -= 1;
                        break;
                    }
                    clock.advance(25_000);
                },
                Err(err) => panic!("unexpected append error: {err}"),
            }
        }
        // Drain periodically and release old segments into the reuse pool.
        if submitted >= 3 {
            while submitted > 0 {
                if let Some(res) = wal.poll_append() {
                    res.unwrap();
                    submitted -= 1;
                } else {
                    clock.advance(25_000);
                }
            }
            let durable = wal.last();
            if durable.0 > 2 {
                wal.release_before(durable).unwrap();
            }
        }
    }

    while submitted > 0 {
        if let Some(res) = wal.poll_append() {
            res.unwrap();
            submitted -= 1;
        } else {
            clock.advance(25_000);
        }
    }

    wal.flush_archive().unwrap();
    wal.archive_active_segment().unwrap();
    let archived = worm_sink.all_segments().unwrap();
    assert!(
        archived.len() >= 6,
        "expected >= 6 archived segments across fresh and reused pool segments, got {}",
        archived.len()
    );

    let replayed = replay_archived_segments(&archived).unwrap();
    assert_eq!(replayed.len(), expected.len());
    for (rec, (lsn, payload)) in replayed.iter().zip(expected.iter()) {
        assert_eq!(rec.lsn, *lsn);
        assert_eq!(rec.payload, *payload);
    }
}

#[test]
fn sink_failure_keeps_wal_running_retains_unshipped_segments_and_recovers_in_order() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    struct FlakySink {
        down: AtomicBool,
        failed_attempts: AtomicU64,
        shipped: Mutex<Vec<u64>>,
    }

    impl WalArchiveCallback for FlakySink {
        fn on_segment_sealed(&self, segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
            if self.down.load(Ordering::Acquire) {
                self.failed_attempts.fetch_add(1, Ordering::Relaxed);
                return Err(ArchiveHookError::Sink(
                    "simulated WORM upload outage".to_string(),
                ));
            }
            self.shipped.lock().unwrap().push(segment.segment_seq);
            Ok(())
        }
    }

    let clock = SimClock::new(0);
    let disk = SimDisk::new(501, clock.clone());
    let callback = Arc::new(FlakySink {
        down: AtomicBool::new(true),
        failed_attempts: AtomicU64::new(0),
        shipped: Mutex::new(Vec::new()),
    });

    let mut wal = Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
    )
    .unwrap()
    .with_archive_callback(callback.clone());

    for i in 0u8..20 {
        append_durable(&mut wal, &clock, &[&[i; 900]]).unwrap();
    }
    let segs_before_recovery = wal.segments();
    assert!(
        segs_before_recovery >= 5,
        "expected multiple rolls while sink is down, got {segs_before_recovery}"
    );
    assert!(!wal.is_stopped());

    // Flushing while the sink is down reports the sink error without halting the WAL.
    assert!(matches!(wal.flush_archive(), Err(LogError::Io(_))));
    assert!(!wal.is_stopped());
    assert!(callback.failed_attempts.load(Ordering::Relaxed) >= 1);
    assert!(wal.last_archive_error().is_some());
    assert_eq!(wal.archive_shipped_seq(), 0);

    // release_before must retain every unshipped closed segment (including through WalReader).
    let durable = wal.last();
    wal.release_before(durable).unwrap();
    assert_eq!(wal.segments(), segs_before_recovery);
    let mut reader = wal.reader().unwrap();
    reader.release_before(durable).unwrap();
    assert_eq!(wal.segments(), segs_before_recovery);

    // Sink recovers: flush_archive delivers every closed segment in ascending order.
    callback.down.store(false, Ordering::Release);
    wal.flush_archive().unwrap();
    assert!(wal.last_archive_error().is_none());
    let expected_closed: Vec<u64> = (1..segs_before_recovery as u64).collect();
    assert_eq!(*callback.shipped.lock().unwrap(), expected_closed);
    assert_eq!(wal.archive_shipped_seq(), (segs_before_recovery - 1) as u64);

    // Once shipped, release_before reclaims all closed segments cleanly.
    wal.release_before(durable).unwrap();
    assert_eq!(wal.segments(), 1);
    assert!(!wal.is_stopped());
}

#[test]
fn close_with_failing_archive_sink_does_not_halt_or_advance_mark() {
    struct AlwaysFail;

    impl WalArchiveCallback for AlwaysFail {
        fn on_segment_sealed(&self, _segment: SealedWalSegment) -> Result<(), ArchiveHookError> {
            Err(ArchiveHookError::Sink("sink unreachable".to_string()))
        }
    }

    let clock = SimClock::new(0);
    let disk = SimDisk::new(502, clock.clone());
    disk.set_write_unit(1);
    let cfg = WalConfig {
        segment_size: 4096,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(disk.dir("wal"), cfg.clone())
        .unwrap()
        .with_archive_callback(Arc::new(AlwaysFail));

    append_durable(&mut wal, &clock, &[&[0x11; 512]]).unwrap();
    wal.close().unwrap();
    assert!(!wal.is_stopped());
    assert!(wal.last_archive_error().is_some());
    assert_eq!(wal.archive_shipped_seq(), 0);
    assert!(!disk.dir("wal").exists("archived").unwrap());
    drop(wal);

    // Reopening appends into segment 1 because ArchivedMark was not advanced.
    let mut wal = Wal::open(disk.dir("wal"), cfg).unwrap();
    assert_eq!(wal.segments(), 1);
    append_durable(&mut wal, &clock, &[&[0x22; 128]]).unwrap();
    assert_eq!(wal.segments(), 1);
    wal.close().unwrap();
}

#[test]
fn runtime_worm_archive_callback_destroys_data_dir_restores_pitr_and_snapshot_and_resumes_archiving()
 {
    use zr_core::{PartitionRule, RoutingSeed};
    use zr_io::Faults;
    use zr_runtime::{
        DirStorage, Outcome, PartitionWormRestore, Runtime, Storage, WormArchiveSink,
    };
    use zr_testkit::ledger::{Answer, Command, Ledger, Query};

    let no_faults = Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..Faults::default()
    };

    let primary_disk = SimDisk::new(30901, SimClock::new(0));
    primary_disk.set_faults(no_faults.clone());
    let worm_disk = SimDisk::new(30902, SimClock::new(0));
    worm_disk.set_faults(no_faults.clone());

    let sink0 = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm-p0")));
    let sink1 = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm-p1")));
    let sinks = [Arc::clone(&sink0), Arc::clone(&sink1)];

    let seed = RoutingSeed::from_bytes([0x42; 16]);
    let primary_storage = DirStorage::new(primary_disk.dir("primary"))
        .segment_size(4096)
        .routing_seed(seed);

    let s0 = Arc::clone(&sink0);
    let s1 = Arc::clone(&sink1);
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|cfg| {
            // Take periodic snapshots so we can also exercise snapshot + post-snapshot
            // WORM segment recovery after earlier segments are trimmed.
            cfg.snapshot_every = 20;
        })
        .storage(primary_storage)
        .wal_archive_callback(move |pid| match pid {
            0 => Some(Arc::clone(&s0) as Arc<dyn WalArchiveCallback>),
            1 => Some(Arc::clone(&s1) as Arc<dyn WalArchiveCallback>),
            _ => None,
        })
        .start()
        .expect("start primary runtime with WORM archive callback");

    let handle = runtime.handle();
    let mut expected_balances: BTreeMap<String, u64> = BTreeMap::new();
    let mut midpoint_balances: BTreeMap<String, u64> = BTreeMap::new();
    let mut midpoint_lsns = [Lsn::ZERO; 2];

    for i in 0..120u64 {
        let acct = format!("acct-{:02}", i % 16);
        let amount = (i % 11) + 1;
        let pid = handle.partition_of(acct.as_bytes()) as usize;
        match handle
            .command(acct.as_str(), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted { position, .. } => {
                *expected_balances.entry(acct).or_insert(0) += amount;
                if i < 60 {
                    midpoint_lsns[pid] = position.lsn;
                }
            }
            other => panic!("unexpected primary deposit outcome: {other:?}"),
        }
        if i == 59 {
            midpoint_balances = expected_balances.clone();
        }
    }

    // Grab partition 0's latest snapshot before destroying the primary data dir
    // so we can also test snapshot + post-snapshot archive recovery.
    drop(handle);
    runtime.shutdown();

    let mut snap_probe = DirStorage::new(primary_disk.dir("primary"));
    let p0_snap = snap_probe
        .snapshots(0)
        .expect("open p0 snapshots")
        .and_then(|mut store| store.latest().expect("read p0 latest snapshot"));
    drop(snap_probe);

    // Both partitions rolled multiple segments and sealed their final active
    // segment during `runtime.shutdown()`.
    assert!(
        sinks[0].list_sequences().unwrap().len() >= 2,
        "expected >= 2 archived segments for partition 0"
    );
    assert!(
        sinks[1].list_sequences().unwrap().len() >= 2,
        "expected >= 2 archived segments for partition 1"
    );

    // Destroy the primary data directory completely.
    primary_disk.wipe("primary");
    assert!(primary_disk.durable_names("primary").is_empty());

    // 1. Full disaster-recovery restore into a fresh data directory, re-attaching
    //    the SAME WORM archive sinks and continuing to commit new commands.
    let dr_disk = SimDisk::new(30903, SimClock::new(0));
    dr_disk.set_faults(no_faults.clone());
    let dr_storage = DirStorage::new(dr_disk.dir("restored")).segment_size(4096);
    let report = dr_storage
        .restore_from_worm_archive(
            &[
                PartitionWormRestore::new(&sink0),
                PartitionWormRestore::new(&sink1),
            ],
            seed,
            PartitionRule::WholeKey,
        )
        .expect("restore fresh data dir from WORM archives");
    assert_eq!(report.partitions, 2);
    assert!(report.partition_lsns[0] > Lsn::ZERO);
    assert!(report.partition_lsns[1] > Lsn::ZERO);

    let s0_dr = Arc::clone(&sink0);
    let s1_dr = Arc::clone(&sink1);
    let recovered = Runtime::builder(Ledger)
        .partitions(2)
        .storage(dr_storage)
        .wal_archive_callback(move |pid| match pid {
            0 => Some(Arc::clone(&s0_dr) as Arc<dyn WalArchiveCallback>),
            1 => Some(Arc::clone(&s1_dr) as Arc<dyn WalArchiveCallback>),
            _ => None,
        })
        .start()
        .expect("start recovered runtime on restored data dir");
    let rec_handle = recovered.handle();
    for (acct, &expected) in &expected_balances {
        match rec_handle.query(acct.as_str(), Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(got),
                ..
            } => assert_eq!(got, expected, "account {acct}"),
            other => panic!("unexpected query outcome on recovered runtime: {other:?}"),
        }
    }

    // Appending post-recovery commands must roll cleanly onto `last_seq + 1` in
    // the existing WORM sinks without triggering WormOverwriteRejected.
    for i in 0..24u64 {
        let acct = format!("acct-{:02}", i % 16);
        assert!(matches!(
            rec_handle
                .command(acct.as_str(), Command::Deposit(5))
                .wait(),
            Outcome::Accepted { .. }
        ));
    }
    drop(rec_handle);
    recovered.shutdown();

    // 2. Point-in-time recovery (PITR) to `midpoint_lsns` into a second fresh data dir.
    let pitr_disk = SimDisk::new(30904, SimClock::new(0));
    pitr_disk.set_faults(no_faults.clone());
    let pitr_storage = DirStorage::new(pitr_disk.dir("pitr")).segment_size(4096);
    pitr_storage
        .restore_from_worm_archive(
            &[
                PartitionWormRestore::new(&sink0).with_target_lsn(midpoint_lsns[0]),
                PartitionWormRestore::new(&sink1).with_target_lsn(midpoint_lsns[1]),
            ],
            seed,
            PartitionRule::WholeKey,
        )
        .expect("restore PITR data dir from WORM archives");
    let pitr_rt = Runtime::builder(Ledger)
        .partitions(2)
        .storage(pitr_storage)
        .start()
        .expect("start PITR runtime");
    let pitr_handle = pitr_rt.handle();
    for i in 0..16u64 {
        let acct = format!("acct-{i:02}");
        let want = midpoint_balances.get(&acct).copied().unwrap_or(0);
        match pitr_handle.query(acct.as_str(), Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(got),
                ..
            } => {
                assert_eq!(got, want, "PITR balance mismatch for {acct}");
            }
            other => panic!("unexpected PITR query outcome: {other:?}"),
        }
    }
    drop(pitr_handle);
    pitr_rt.shutdown();

    // 3. Base snapshot + post-snapshot WORM segments (simulating retention purge of
    //    archived segments strictly below `snap_lsn`).
    if let Some((snap_lsn, snap_bytes)) = p0_snap {
        let trimmed_p0 = WormArchiveSink::in_memory();
        for seg in sink0.all_segments().unwrap() {
            if seg.last_lsn >= snap_lsn.0 {
                trimmed_p0.on_segment_sealed(seg).unwrap();
            }
        }
        let snap_disk = SimDisk::new(30905, SimClock::new(0));
        snap_disk.set_faults(no_faults);
        let snap_storage = DirStorage::new(snap_disk.dir("snap-restored")).segment_size(4096);
        snap_storage
            .restore_from_worm_archive(
                &[
                    PartitionWormRestore::new(&trimmed_p0).with_snapshot(snap_lsn, &snap_bytes),
                    PartitionWormRestore::new(&sink1),
                ],
                seed,
                PartitionRule::WholeKey,
            )
            .expect("restore from base snapshot + post-snapshot WORM segments");
        let snap_rt = Runtime::builder(Ledger)
            .partitions(2)
            .storage(snap_storage)
            .start()
            .expect("start snapshot-restored runtime");
        let snap_handle = snap_rt.handle();
        for (acct, &base_bal) in &expected_balances {
            // Note: `sink0` and `sink1` also received the 24 post-recovery deposits (+5 each for
            // accounts 0..16 once, and 0..8 twice). Verify every account matches `recovered`!
            let extra = {
                let idx: u64 = acct["acct-".len()..].parse().unwrap();
                if idx < 8 { 10 } else { 5 }
            };
            match snap_handle.query(acct.as_str(), Query::Balance).wait() {
                Outcome::Answer {
                    answer: Answer(got),
                    ..
                } => {
                    assert_eq!(got, base_bal + extra, "snapshot-restored account {acct}");
                }
                other => panic!("unexpected snapshot-restored query outcome: {other:?}"),
            }
        }
        drop(snap_handle);
        snap_rt.shutdown();
    }
}

#[test]
fn seeded_blob_ref_and_worm_archive_disk_fault_and_crash_sweep() {
    use zr_io::Faults;
    use zr_wal::{ArchiveReplaySpec, restore_wal_dir_from_archive};

    for seed in [0x0222_1551_u64, 0x0222_1552] {
        let rng = SimRng::new(seed);
        let clock = SimClock::new(0);
        let disk = SimDisk::new(seed, clock.clone());
        let ns = NamespaceId::generate(&rng).unwrap();
        let scope = KeyScopeId::generate(&rng).unwrap();

        let faults = Faults {
            write_fail: (1, 10),
            sync_fail: (1, 14),
            read_fail: (1, 16),
            crash_tear: (1, 2),
            crash_keep: (1, 2),
            latency: (0, 0),
            ..Faults::default()
        };
        disk.set_faults(faults.clone());

        // 1. ContentAddressedBlobStore under seeded disk write/sync/read faults + crashes.
        let mut store = ContentAddressedBlobStore::open(disk.dir("faulty_blobs"));
        let mut committed_blobs: Vec<(BlobRef, Vec<u8>)> = Vec::new();
        let mut blob_faults = 0usize;
        for idx in 0..24usize {
            let mut payload = vec![0u8; 4_000 + (idx % 5) * 3_500];
            rng.fill_bytes(&mut payload).unwrap();
            let bref = loop {
                match store.put_bytes(ns, scope, 1, &payload) {
                    Ok(r) => break r,
                    Err(_) => {
                        blob_faults += 1;
                        if rng.next_u64().unwrap().is_multiple_of(3) {
                            disk.crash();
                            disk.set_faults(faults.clone());
                            store = ContentAddressedBlobStore::open(disk.dir("faulty_blobs"));
                        }
                    }
                }
            };
            committed_blobs.push((bref, payload));
            if idx % 6 == 5 {
                disk.crash();
                disk.set_faults(faults.clone());
                store = ContentAddressedBlobStore::open(disk.dir("faulty_blobs"));
            }
        }
        assert!(
            blob_faults > 0,
            "seed {seed}: expected injected blob I/O faults"
        );
        disk.crash();
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let clean_store = ContentAddressedBlobStore::open(disk.dir("faulty_blobs"));
        for (bref, expected) in &committed_blobs {
            assert_eq!(&clean_store.get_verified(bref).unwrap(), expected);
        }

        // 2. WAL segment rotation -> WormArchiveSink under seeded disk faults + crash -> PITR restore.
        let worm_disk = SimDisk::new(seed ^ 0x99, clock.clone());
        let worm_archive = Arc::new(WormArchiveSink::open_dir(worm_disk.dir("worm")));
        let wal_cfg = WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        };
        let wal_faults = Faults {
            write_fail: (1, 16),
            sync_fail: (1, 20),
            crash_tear: (1, 2),
            crash_keep: (1, 2),
            latency: (0, 0),
            ..Faults::default()
        };
        disk.set_faults(wal_faults.clone());
        let open_wal = || {
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let w = Wal::open(disk.dir("fwal"), wal_cfg.clone())
                .expect("open WAL after fault/crash")
                .with_archive_callback(worm_archive.clone());
            disk.set_faults(wal_faults.clone());
            w
        };
        let mut wal = open_wal();
        let mut durable_records: BTreeMap<Lsn, Vec<u8>> = BTreeMap::new();
        for seq in 0..40u32 {
            let mut rec = vec![(seq & 0xff) as u8; 700];
            rec[..4].copy_from_slice(&seq.to_le_bytes());
            loop {
                match append_durable(&mut wal, &clock, &[&rec]) {
                    Ok(lsn) => {
                        durable_records.insert(lsn, rec);
                        break;
                    }
                    Err(_) => {
                        drop(wal);
                        disk.crash();
                        wal = open_wal();
                        // Reconcile any record that had already reached disk before a post-write crash.
                        disk.set_faults(Faults {
                            latency: (0, 0),
                            ..Faults::default()
                        });
                        let mut seen = BTreeMap::new();
                        wal.replay(Lsn(1), &mut |l, bytes| {
                            seen.insert(l, bytes.to_vec());
                            Ok(())
                        })
                        .unwrap();
                        let already_persisted = seen.values().any(|b| b == &rec);
                        durable_records = seen;
                        disk.set_faults(wal_faults.clone());
                        if already_persisted {
                            break;
                        }
                    }
                }
            }
        }
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        wal.close().unwrap();

        let restored_disk = SimDisk::new(seed ^ 0xAA55, clock.clone());
        let segments = worm_archive.all_segments().unwrap();
        assert!(segments.len() >= 4);
        let last_lsn = *durable_records.keys().next_back().unwrap();
        let restored_through = restore_wal_dir_from_archive(
            restored_disk.dir("restored_wal"),
            &worm_archive,
            &ArchiveReplaySpec::default(),
            4096,
        )
        .unwrap();
        assert_eq!(restored_through, Some(last_lsn));
        let mut restored_wal = Wal::open(restored_disk.dir("restored_wal"), wal_cfg).unwrap();
        let mut replayed = BTreeMap::new();
        restored_wal
            .replay(Lsn(1), &mut |l, b| {
                replayed.insert(l, b.to_vec());
                Ok(())
            })
            .unwrap();
        assert_eq!(replayed, durable_records);
    }
}
