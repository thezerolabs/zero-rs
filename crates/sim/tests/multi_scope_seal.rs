//! Deterministic simulation tests for two-level multi-scope sealing:
//!
//! 1. Key-generation rotation under live load, lazy compaction re-encryption
//!    preserving tombstones, clean key retirement after `raise_floor`, and
//!    bit-for-bit repeatability under [`SimRng`].
//! 2. Per-record `sub_salt` wiping via [`InMemorySaltStore`] / `SaltResolver`
//!    returning typed [`SealOpenError::RecordErased`] (never `CorruptFrame`)
//!    across WAL replay and compaction while sorted key binary search and
//!    prefix scans remain completely intact and on-disk bytes leak zero
//!    plaintext.
//! 3. Withholding 1 of 10 scopes (`SetAside::Withheld` / `KeyWithheld`) on a
//!    shared partition while the remaining 9 scopes sustain full read, write,
//!    WAL replay, and compaction throughput with zero errors, followed by
//!    clean resumption after `restore_scope`.

#![forbid(unsafe_code)]

use zr_base::{Entropy, KeyScopeId, NamespaceId, SimRng};
use zr_io::{SimClock, SimDisk};
use zr_seal::{
    ALG_AES_256_GCM, InMemorySaltStore, MULTI_SCOPE_KEY_LEN, MultiScopeKeyRing, NoSaltResolver,
    SealOpenError, WalSealedEntry,
};
use zr_state::block::Op;
use zr_state::format::{FileId, Settings, TableSettings};
use zr_state::merge::{ScopeCompactionJob, compact_scopes_with_set_aside};
use zr_state::run::{Found, RunBuilder, RunSpec};
use zr_state::sealed_block::{
    BlockScope, BlockSealError, SealedCompactionOptions, SealedRun, SealedRunError, SealedRunImage,
    SetAside,
};

const TABLE_ID: u16 = 1;

fn test_settings() -> Settings {
    Settings {
        block_size: 4096,
        tables: vec![TableSettings::records(TABLE_ID)],
        ..Settings::default()
    }
}

fn table_key(suffix: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + suffix.len());
    out.extend_from_slice(&TABLE_ID.to_be_bytes());
    out.extend_from_slice(suffix.as_bytes());
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn run_spec(id: FileId, level: u8, first_pos: u64, last_pos: u64, inputs: Vec<FileId>) -> RunSpec {
    RunSpec {
        id,
        level,
        last_level: level > 0,
        last: true,
        first_position: first_pos,
        last_position: last_pos,
        inputs,
    }
}

/// Runs a complete live-load key rotation, compaction, `raise_floor`, and key
/// retirement scenario under a seeded [`SimRng`] and returns the resulting
/// compacted run bytes so determinism can be asserted bit-for-bit.
fn run_rotation_simulation(seed: u64) -> Vec<u8> {
    let master_rng = SimRng::new(seed);
    let key_rng = master_rng.fork();
    let salt_rng = master_rng.fork();
    let ring_rng = master_rng.fork();

    let ns = NamespaceId::generate(&key_rng).unwrap();
    let scope_id = KeyScopeId::generate(&key_rng).unwrap();
    let scope = BlockScope::new(ns, scope_id);

    let mut ring = MultiScopeKeyRing::with_entropy(ring_rng);
    let mut salts = InMemorySaltStore::new();
    let settings = test_settings();

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(seed ^ 0xA5A5, clock);
    let dir = disk.dir("partition-0");

    // Generation 1: initial live writes across sorted prefixes.
    let key_g1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    ring.insert_aes256_key(ns, scope_id, 1, &key_g1).unwrap();
    assert_eq!(ring.active_gen(ns, scope_id), Some(1));

    let id1 = FileId::new(1, 0, 0).unwrap();
    let mut b1 = RunBuilder::with_capacity(run_spec(id1, 0, 1, 30, Vec::new()), &settings, 32768);
    for i in 0..30u64 {
        let k = table_key(&format!("acct/{i:04}"));
        let record_id = 100 + i;
        salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
        let plain = format!("balance-g1-{i:04}");
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        b1.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run1 = b1.finish_sealed(scope, &ring).unwrap();
    assert_eq!(run1.header.key_gen, 1);
    run1.write_to_dir(&*dir, "run_g1.srun").unwrap();

    // Ensure no plaintext keys or values appear on disk.
    assert!(!contains_subslice(&run1.bytes, b"acct/0000"));
    assert!(!contains_subslice(&run1.bytes, b"balance-g1-0000"));

    // Rotate to Generation 2 under live load: overwrite even keys and delete multiples of 5.
    let key_g2 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    let gen2 = ring
        .rotate_key(ns, scope_id, ALG_AES_256_GCM, &key_g2)
        .unwrap();
    assert_eq!(gen2, 2);

    let id2 = FileId::new(2, 0, 0).unwrap();
    let mut b2 = RunBuilder::with_capacity(run_spec(id2, 0, 31, 60, Vec::new()), &settings, 32768);
    for i in 0..30u64 {
        let k = table_key(&format!("acct/{i:04}"));
        if i % 5 == 0 {
            b2.add(Op::Delete, &k, &[]).unwrap();
        } else if i % 2 == 0 {
            let record_id = 200 + i;
            salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
            let plain = format!("balance-g2-{i:04}");
            let sealed_val = ring
                .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
                .unwrap();
            b2.add(Op::Put, &k, &sealed_val).unwrap();
        }
    }
    let run2 = b2.finish_sealed(scope, &ring).unwrap();
    assert_eq!(run2.header.key_gen, 2);
    run2.write_to_dir(&*dir, "run_g2.srun").unwrap();

    // Rotate to Generation 3 under live load: append new prefix keys.
    let key_g3 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    let gen3 = ring
        .rotate_key(ns, scope_id, ALG_AES_256_GCM, &key_g3)
        .unwrap();
    assert_eq!(gen3, 3);

    let id3 = FileId::new(3, 0, 0).unwrap();
    let mut b3 = RunBuilder::with_capacity(run_spec(id3, 0, 61, 80, Vec::new()), &settings, 32768);
    for i in 0..10u64 {
        let k = table_key(&format!("order/{i:04}"));
        let record_id = 300 + i;
        salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
        let plain = format!("order-g3-{i:04}");
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        b3.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run3 = b3.finish_sealed(scope, &ring).unwrap();
    assert_eq!(run3.header.key_gen, 3);
    run3.write_to_dir(&*dir, "run_g3.srun").unwrap();

    // Reload from simulated disk before raising floor and compacting.
    let disk_r1 = SealedRunImage::read_from_dir(&*dir, "run_g1.srun").unwrap();
    let disk_r2 = SealedRunImage::read_from_dir(&*dir, "run_g2.srun").unwrap();
    let disk_r3 = SealedRunImage::read_from_dir(&*dir, "run_g3.srun").unwrap();

    // Raise floor to 3: gen 1 and gen 2 runs must be flagged for lazy re-encryption,
    // while gen 3 is already compliant.
    ring.raise_floor(ns, scope_id, 3).unwrap();
    assert!(disk_r1.needs_reencrypt(&ring).unwrap());
    assert!(disk_r2.needs_reencrypt(&ring).unwrap());
    assert!(!disk_r3.needs_reencrypt(&ring).unwrap());

    // Compact all three runs (newest -> oldest) preserving tombstones.
    let comp_id = FileId::new(4, 1, 0).unwrap();
    let comp_spec = run_spec(comp_id, 1, 1, 80, vec![id1, id2, id3]);
    let outcome = ring
        .compact_two_layer_runs(
            &[&disk_r3, &disk_r2, &disk_r1],
            comp_spec,
            &settings,
            SealedCompactionOptions {
                drop_tombstones: false,
            },
            &salts,
            |k| k.to_vec(),
        )
        .unwrap();

    assert!(outcome.reencrypted);
    assert_eq!(outcome.output_key_gen, 3);
    assert_eq!(outcome.tombstones_preserved, 6);
    assert_eq!(outcome.entries_written, 40);

    let compacted = outcome.output.expect("compacted output run");
    assert_eq!(compacted.header.key_gen, 3);
    assert!(!compacted.needs_reencrypt(&ring).unwrap());
    compacted.write_to_dir(&*dir, "run_compacted.srun").unwrap();

    // Retire generations below the raised floor (1 and 2 must be wiped and removed).
    let retired = ring.retire_below_floor(ns, scope_id);
    assert_eq!(retired, 2);
    assert_eq!(ring.generations(ns, scope_id), vec![3]);

    // Old runs sealed with retired generations can no longer be opened.
    let err_r1 = SealedRun::open(&disk_r1, &ring)
        .err()
        .expect("retired gen 1 must fail");
    assert!(matches!(
        err_r1,
        SealedRunError::Seal(BlockSealError::KeyRetired {
            namespace_id,
            key_scope,
            key_gen: 1,
            min_gen: 3,
        }) if namespace_id == ns && key_scope == scope_id
    ));
    let err_r2 = SealedRun::open(&disk_r2, &ring)
        .err()
        .expect("retired gen 2 must fail");
    assert!(matches!(
        err_r2,
        SealedRunError::Seal(BlockSealError::KeyRetired {
            namespace_id,
            key_scope,
            key_gen: 2,
            min_gen: 3,
        }) if namespace_id == ns && key_scope == scope_id
    ));

    // Reload compacted run from disk and verify every key, tombstone, and prefix scan under gen 3.
    let reloaded = SealedRunImage::read_from_dir(&*dir, "run_compacted.srun").unwrap();
    let opened = SealedRun::open(&reloaded, &ring).unwrap();

    for i in 0..30u64 {
        let k = table_key(&format!("acct/{i:04}"));
        let found = opened.get(None, &k).unwrap();
        if i % 5 == 0 {
            assert_eq!(
                found,
                Found::Entry {
                    op: Op::Delete,
                    value: Vec::new(),
                }
            );
        } else {
            let Found::Entry { op: Op::Put, value } = found else {
                panic!("expected live Put for acct/{i:04}");
            };
            let opened_rec = ring
                .open_record_with_header(None, &k, &value, &salts)
                .unwrap();
            assert_eq!(opened_rec.header.key_gen, 3);
            let expected = if i % 2 == 0 {
                format!("balance-g2-{i:04}")
            } else {
                format!("balance-g1-{i:04}")
            };
            assert_eq!(opened_rec.plaintext, expected.as_bytes());
        }
    }

    let order_entries = opened.scan_prefix(&table_key("order/")).unwrap();
    assert_eq!(order_entries.len(), 10);
    for (idx, entry) in order_entries.iter().enumerate() {
        let expected_key = table_key(&format!("order/{idx:04}"));
        assert_eq!(entry.key, expected_key);
        let rec = ring
            .open_record_with_header(None, &entry.key, &entry.value, &salts)
            .unwrap();
        assert_eq!(rec.header.key_gen, 3);
        assert_eq!(rec.plaintext, format!("order-g3-{idx:04}").as_bytes());
    }

    reloaded.bytes
}

#[test]
fn key_gen_rotation_under_live_load_compaction_and_raise_floor_retirement() {
    let run_a = run_rotation_simulation(0x0310_1460);
    let run_b = run_rotation_simulation(0x0310_1460);
    // SimRng guarantees bit-for-bit identical encrypted run output for the same seed.
    assert_eq!(run_a, run_b);
}

#[test]
fn wal_replay_and_compaction_across_rotation_and_crypto_shred_remain_crash_safe() {
    use zr_core::{Log, Lsn, Records};
    use zr_io::Faults;
    use zr_wal::{Wal, WalConfig};

    let master_rng = SimRng::new(0x0310_E4A5);
    let key_rng = master_rng.fork();
    let salt_rng = master_rng.fork();
    let ring_rng = master_rng.fork();

    let ns = NamespaceId::generate(&key_rng).unwrap();
    let scope_id = KeyScopeId::generate(&key_rng).unwrap();
    let scope = BlockScope::new(ns, scope_id);

    let mut ring = MultiScopeKeyRing::with_entropy(ring_rng);
    let mut salts = InMemorySaltStore::new();
    let settings = test_settings();

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x0415_CAFE, clock.clone());
    let wal_cfg = WalConfig {
        segment_size: 16 * 1024,
        ..WalConfig::default()
    };

    let encode_wal_entry = |record_id: u64, aad: &[u8], sealed: &[u8]| -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + aad.len() + sealed.len());
        buf.extend_from_slice(&record_id.to_le_bytes());
        buf.extend_from_slice(&(aad.len() as u32).to_le_bytes());
        buf.extend_from_slice(aad);
        buf.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        buf.extend_from_slice(sealed);
        buf
    };
    let decode_wal_entry = |raw: &[u8]| -> (u64, Vec<u8>, Vec<u8>) {
        let rid = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let alen = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let aad = raw[12..12 + alen].to_vec();
        let slen = u32::from_le_bytes(raw[12 + alen..16 + alen].try_into().unwrap()) as usize;
        let sealed = raw[16 + alen..16 + alen + slen].to_vec();
        assert_eq!(16 + alen + slen, raw.len());
        (rid, aad, sealed)
    };
    let append_durable = |wal: &mut Wal, clk: &SimClock, payload: &[u8]| -> Lsn {
        let mut batch = Records::new();
        batch.push(payload);
        wal.begin_append(&batch).unwrap();
        loop {
            if let Some(res) = wal.poll_append() {
                return res.unwrap();
            }
            clk.advance(25_000);
        }
    };
    let scan_wal_segs = |dir_name: &str, forbidden: &[&[u8]]| -> usize {
        let dir = disk.dir(dir_name);
        let segs: Vec<String> = dir
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| n.ends_with(".seg"))
            .collect();
        for name in &segs {
            let f = dir.open(name).unwrap();
            let len = f.len().unwrap() as usize;
            let mut bytes = vec![0u8; len];
            if len > 0 {
                f.read_at(0, &mut bytes).unwrap();
            }
            for &needle in forbidden {
                assert!(
                    !contains_subslice(&bytes, needle),
                    "plaintext {:?} leaked in {dir_name}/{name}",
                    String::from_utf8_lossy(needle)
                );
            }
        }
        segs.len()
    };

    let k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    ring.insert_aes256_key(ns, scope_id, 1, &k1).unwrap();

    let mut wal = Wal::open(disk.dir("wal"), wal_cfg.clone()).unwrap();

    let id1 = FileId::new(1, 0, 0).unwrap();
    let mut b1 = RunBuilder::with_capacity(run_spec(id1, 0, 1, 20, Vec::new()), &settings, 32768);
    for i in 0..20u64 {
        let record_id = 1 + i;
        let k = table_key(&format!("user/{i:04}"));
        salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
        let plain = format!("user-payload-{i:04}-{}", "U".repeat(900));
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        let framed = encode_wal_entry(record_id, &k, &sealed_val);
        assert_eq!(append_durable(&mut wal, &clock, &framed), Lsn(record_id));
        b1.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run1 = b1.finish_sealed(scope, &ring).unwrap();

    // Rotate to generation 2 for the second run and continue appending to the same WAL.
    let k2 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    assert_eq!(
        ring.rotate_key(ns, scope_id, ALG_AES_256_GCM, &k2).unwrap(),
        2
    );
    let id2 = FileId::new(2, 0, 0).unwrap();
    let mut b2 = RunBuilder::with_capacity(run_spec(id2, 0, 21, 40, Vec::new()), &settings, 32768);
    for i in 0..20u64 {
        let record_id = 21 + i;
        let k = table_key(&format!("order/{i:04}"));
        salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
        let plain = format!("order-payload-{i:04}-{}", "O".repeat(900));
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        let framed = encode_wal_entry(record_id, &k, &sealed_val);
        assert_eq!(append_durable(&mut wal, &clock, &framed), Lsn(record_id));
        b2.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run2 = b2.finish_sealed(scope, &ring).unwrap();

    // Verify encrypted runs and rotated 16 KiB WAL `.seg` files leak zero plaintext.
    assert!(!contains_subslice(&run1.bytes, b"user/0000"));
    assert!(!contains_subslice(&run1.bytes, b"user-payload-0000"));
    assert!(!contains_subslice(&run2.bytes, b"order/0000"));
    // `encode_wal_entry` carries `extra_aad` (the record key) alongside the
    // sealed payload so replay can reconstruct `WalSealedEntry`; verify no
    // plaintext payload leaks into rotated 16 KiB WAL `.seg` files.
    let forbidden: &[&[u8]] = &[b"user-payload-", b"order-payload-"];
    let seg_count = scan_wal_segs("wal", forbidden);
    assert!(
        seg_count >= 2,
        "expected rotated WAL segments, got {seg_count}"
    );

    // Crash with a torn tail write on record 41.
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        latency: (100_000, 300_000),
        ..Faults::default()
    });
    let torn_payload = vec![0xEE; 8 * 1024];
    let mut torn_batch = Records::new();
    torn_batch.push(&torn_payload);
    wal.begin_append(&torn_batch).unwrap();
    drop(wal);
    disk.crash();
    disk.set_faults(Faults::default());

    // Reopen WAL: torn tail is cut off and records 1..=40 replay intact.
    let mut reopened = Wal::open(disk.dir("wal"), wal_cfg.clone()).unwrap();
    assert_eq!(reopened.last(), Lsn(40));
    let mut wal_storage: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::new();
    reopened
        .replay(Lsn(1), &mut |_lsn, raw| {
            wal_storage.push(decode_wal_entry(raw));
            Ok(())
        })
        .unwrap();
    assert_eq!(wal_storage.len(), 40);
    drop(reopened);

    // Wipe sub_salt for 10 records (every 4th record id: 4, 8, 12, ..., 40).
    let is_wiped = |rid: u64| rid.is_multiple_of(4);
    for rid in 1..=40u64 {
        if is_wiped(rid) {
            assert!(salts.erase(ns, scope_id, rid));
        }
    }
    assert_eq!(salts.erased_count(), 10);
    assert_eq!(salts.active_count(), 30);

    // 1. WAL replay: every wiped record returns typed RecordErased (NEVER CorruptFrame).
    for (rid, aad, sealed) in &wal_storage {
        let entry = WalSealedEntry {
            record_id: *rid,
            extra_aad: aad,
            sealed,
        };
        let res = ring.replay_wal_record(entry, &salts);
        if is_wiped(*rid) {
            let err = res.expect_err("wiped record must fail with RecordErased");
            assert_eq!(
                err,
                SealOpenError::RecordErased {
                    namespace_id: ns,
                    key_scope: scope_id,
                    record_id: *rid,
                }
            );
            assert!(!matches!(err, SealOpenError::CorruptFrame(_)));
            assert!(!matches!(err, SealOpenError::Authentication));
        } else {
            let opened = res.expect("live WAL record must decrypt");
            assert_eq!(opened.record_id, *rid);
        }
    }

    let wal_refs: Vec<WalSealedEntry<'_>> = wal_storage
        .iter()
        .map(|(rid, aad, sealed)| WalSealedEntry {
            record_id: *rid,
            extra_aad: aad,
            sealed,
        })
        .collect();
    let wal_report = ring.replay_wal_batch(&wal_refs, &salts).unwrap();
    assert_eq!(wal_report.decrypted.len(), 30);
    assert_eq!(wal_report.erased.len(), 10);
    assert!(wal_report.set_aside.is_empty());
    assert!(wal_report.erased.iter().all(SealOpenError::is_erased));

    // Compacted WAL rewrite with authenticated ZRE1 v2 erased markers + second crash reopen.
    let mut compacted_wal = Wal::open(disk.dir("wal-compacted"), wal_cfg.clone()).unwrap();
    for (seq, (rid, aad, sealed)) in wal_storage.iter().enumerate() {
        let replacement = if is_wiped(*rid) {
            ring.seal_erased_marker(ns, scope_id, *rid, aad, &salts)
                .unwrap()
        } else {
            sealed.clone()
        };
        let framed = encode_wal_entry(*rid, aad, &replacement);
        assert_eq!(
            append_durable(&mut compacted_wal, &clock, &framed),
            Lsn(seq as u64 + 1)
        );
    }
    drop(compacted_wal);
    let _ = disk.dir("wal-compacted").remove("closed");
    disk.dir("wal-compacted").sync().unwrap();
    disk.crash();

    assert!(scan_wal_segs("wal-compacted", forbidden) >= 2);
    let mut reopened_compacted = Wal::open(disk.dir("wal-compacted"), wal_cfg).unwrap();
    assert_eq!(reopened_compacted.last(), Lsn(40));
    let mut compacted_entries = Vec::new();
    reopened_compacted
        .replay(Lsn(1), &mut |_lsn, raw| {
            compacted_entries.push(decode_wal_entry(raw));
            Ok(())
        })
        .unwrap();
    let compacted_refs: Vec<WalSealedEntry<'_>> = compacted_entries
        .iter()
        .map(|(rid, aad, sealed)| WalSealedEntry {
            record_id: *rid,
            extra_aad: aad,
            sealed,
        })
        .collect();
    let compacted_report = ring.replay_wal_batch(&compacted_refs, &salts).unwrap();
    assert_eq!(compacted_report.decrypted.len(), 30);
    assert_eq!(compacted_report.erased.len(), 10);
    assert!(compacted_report.set_aside.is_empty());

    // 2. Genuine corruption on a live record is still strictly distinguished from erasure.
    let mut tampered = wal_storage[0].2.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    assert_eq!(
        ring.open_record(Some(1), &wal_storage[0].1, &tampered, &salts),
        Err(SealOpenError::Authentication)
    );
    assert!(matches!(
        ring.open_record(Some(1), &wal_storage[0].1, &tampered[..10], &salts),
        Err(SealOpenError::CorruptFrame(_))
    ));

    // 3. Raise floor to 2, compact both runs, and retire gen 1.
    ring.raise_floor(ns, scope_id, 2).unwrap();
    let comp_id = FileId::new(3, 1, 0).unwrap();
    let outcome = ring
        .compact_two_layer_runs(
            &[&run2, &run1],
            run_spec(comp_id, 1, 1, 40, vec![id1, id2]),
            &settings,
            SealedCompactionOptions {
                drop_tombstones: false,
            },
            &salts,
            |k| k.to_vec(),
        )
        .unwrap();
    assert!(outcome.reencrypted);
    assert_eq!(outcome.output_key_gen, 2);
    assert_eq!(outcome.entries_written, 40);
    assert_eq!(outcome.erased_markers_preserved, 10);
    assert_eq!(ring.retire_below_floor(ns, scope_id), 1);

    // 4. Sorted binary search (`get`) and prefix scans (`scan_prefix`) stay completely intact
    //    after compaction and gen-1 retirement; erased records still yield RecordErased.
    let compacted = outcome.output.expect("compacted run");
    let opened = SealedRun::open(&compacted, &ring).unwrap();

    let user_scan = opened.scan_prefix(&table_key("user/")).unwrap();
    assert_eq!(user_scan.len(), 20);
    for (idx, entry) in user_scan.iter().enumerate() {
        let rid = 1 + idx as u64;
        let expected_key = table_key(&format!("user/{idx:04}"));
        assert_eq!(entry.key, expected_key);

        assert_eq!(
            opened.get(None, &expected_key).unwrap(),
            Found::Entry {
                op: Op::Put,
                value: entry.value.clone(),
            }
        );

        let opened_val = ring.open_record(Some(rid), &entry.key, &entry.value, &salts);
        if is_wiped(rid) {
            assert_eq!(
                opened_val,
                Err(SealOpenError::RecordErased {
                    namespace_id: ns,
                    key_scope: scope_id,
                    record_id: rid,
                })
            );
        } else {
            let expected = format!("user-payload-{idx:04}-{}", "U".repeat(900));
            assert_eq!(opened_val.unwrap(), expected.as_bytes());
        }
    }

    let order_scan = opened.scan_prefix(&table_key("order/")).unwrap();
    assert_eq!(order_scan.len(), 20);
    for (idx, entry) in order_scan.iter().enumerate() {
        let rid = 21 + idx as u64;
        let expected_key = table_key(&format!("order/{idx:04}"));
        assert_eq!(entry.key, expected_key);
        let opened_val = ring.open_record(Some(rid), &entry.key, &entry.value, &salts);
        if is_wiped(rid) {
            assert_eq!(
                opened_val,
                Err(SealOpenError::RecordErased {
                    namespace_id: ns,
                    key_scope: scope_id,
                    record_id: rid,
                })
            );
        } else {
            let expected = format!("order-payload-{idx:04}-{}", "O".repeat(900));
            assert_eq!(opened_val.unwrap(), expected.as_bytes());
        }
    }
}

#[test]
fn key_rotation_under_live_load_in_sim_world() {
    use std::sync::{Arc, RwLock};
    use zero_rs_sim::{LOG_DIR, SimConfig, World};
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    };
    use zr_engine::Outcome;
    use zr_seal::SealedFrameHeader;

    #[derive(Clone)]
    struct WorldSealApp {
        ns: NamespaceId,
        scope: KeyScopeId,
        keys: Arc<RwLock<MultiScopeKeyRing<SimRng>>>,
        salts: Arc<RwLock<InMemorySaltStore>>,
    }

    #[derive(Clone, Debug)]
    struct SealCmd {
        rid: u64,
        payload: Vec<u8>,
    }

    #[derive(Clone, Debug)]
    struct SealFact {
        rid: u64,
        sealed: Vec<u8>,
    }

    impl App for WorldSealApp {
        type Command = SealCmd;
        type Query = ();
        type Fact = SealFact;
        type Reply = u32;
        type Answer = Vec<(u64, u32, Vec<u8>)>;
        type Rejection = String;
        type State = Vec<(u64, u32, Vec<u8>)>;

        fn init(&self, _partition: PartitionId) -> Self::State {
            Vec::new()
        }

        fn decide(
            &self,
            _state: &Self::State,
            cmd: &Self::Command,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<u32, String> {
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let salts = self.salts.read().unwrap_or_else(|e| e.into_inner());
            let sealed = ring
                .seal_record(
                    self.ns,
                    self.scope,
                    cmd.rid,
                    b"world-rot",
                    &cmd.payload,
                    &*salts,
                )
                .map_err(|e| e.to_string())?;
            let (hdr, _) = SealedFrameHeader::decode_framed(&sealed).unwrap();
            facts.push(SealFact {
                rid: cmd.rid,
                sealed,
            });
            Ok(hdr.key_gen)
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let salts = self.salts.read().unwrap_or_else(|e| e.into_inner());
            let opened = ring
                .open_record_with_header(Some(fact.rid), b"world-rot", &fact.sealed, &*salts)
                .expect("decrypt fact during apply/replay");
            state.push((fact.rid, opened.header.key_gen, opened.plaintext));
        }

        fn query(&self, state: &Self::State, _query: &(), _ctx: &QueryCtx<'_>) -> Self::Answer {
            state.clone()
        }

        fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.rid.to_le_bytes());
            out.extend_from_slice(&(fact.sealed.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.sealed);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            if bytes.len() < 12 {
                return Err(CodecError::new("short fact"));
            }
            let rid = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let slen = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            if bytes.len() != 12 + slen {
                return Err(CodecError::new("len mismatch"));
            }
            Ok(DecodeOutcome::Value(SealFact {
                rid,
                sealed: bytes[12..].to_vec(),
            }))
        }

        fn encode_reply(&self, reply: &u32, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u32>, CodecError> {
            Ok(DecodeOutcome::Value(u32::from_le_bytes(
                bytes.try_into().map_err(|_| CodecError::new("reply len"))?,
            )))
        }
    }

    let master = SimRng::new(0x0415_0002);
    let key_rng = master.fork();
    let salt_rng = master.fork();
    let ns = NamespaceId::generate(&key_rng).unwrap();
    let scope = KeyScopeId::generate(&key_rng).unwrap();
    let mut ring = MultiScopeKeyRing::with_entropy(master.fork());
    ring.insert_aes256_key(
        ns,
        scope,
        1,
        &key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap(),
    )
    .unwrap();
    let keys = Arc::new(RwLock::new(ring));
    let salts = Arc::new(RwLock::new(InMemorySaltStore::new()));
    let app = WorldSealApp {
        ns,
        scope,
        keys: Arc::clone(&keys),
        salts: Arc::clone(&salts),
    };

    let mut world = World::new(
        app,
        SimConfig {
            seed: 0x0415_0002,
            segment_size: 16 * 1024,
            ..SimConfig::default()
        },
    )
    .unwrap();

    let mut expected = Vec::new();
    let mut rid = 1u64;
    for key_gen in 1..=3u32 {
        if key_gen > 1 {
            let new_key = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
            let got_gen = keys
                .write()
                .unwrap()
                .rotate_key(ns, scope, ALG_AES_256_GCM, &new_key)
                .unwrap();
            assert_eq!(got_gen, key_gen);
        }
        // Pipeline 15 writes per generation before settling.
        let mut tokens = Vec::new();
        for i in 0..15u64 {
            let plain = format!("live-rot-g{key_gen}-{i:02}").into_bytes();
            salts
                .write()
                .unwrap()
                .provision(ns, scope, rid, &salt_rng)
                .unwrap();
            let tok = world.command(
                format!("k/{rid:03}").as_bytes(),
                None,
                SealCmd {
                    rid,
                    payload: plain.clone(),
                },
            );
            tokens.push((tok, rid, key_gen, plain));
            expected.push((
                rid,
                key_gen,
                format!("live-rot-g{key_gen}-{i:02}").into_bytes(),
            ));
            rid += 1;
        }
        let outcomes = world.settle();
        for (tok, _, exp_gen, _) in tokens {
            let found = outcomes.iter().find(|(t, _)| *t == tok).unwrap();
            assert!(matches!(
                found.1,
                Outcome::Accepted { reply, .. } if reply == exp_gen
            ));
        }
    }

    // Zero plaintext in WAL segments before crash recovery.
    let log_dir = world.disk().dir(LOG_DIR);
    for name in log_dir.list().unwrap() {
        if name.ends_with(".seg") {
            let f = log_dir.open(&name).unwrap();
            let len = f.len().unwrap() as usize;
            let mut bytes = vec![0u8; len];
            if len > 0 {
                f.read_at(0, &mut bytes).unwrap();
            }
            assert!(!contains_subslice(&bytes, b"live-rot-g"));
        }
    }

    // Crash and replay all 45 records across generations 1..=3.
    world.crash().unwrap();
    world.check().unwrap();
    let qtok = world.query(b"k/001", None, ());
    let recovered = world
        .settle()
        .into_iter()
        .find_map(|(t, o)| match o {
            Outcome::Answer { answer, .. } if t == qtok => Some(answer),
            _ => None,
        })
        .expect("query answer after crash");
    assert_eq!(recovered, expected);
}

#[test]
fn ten_scope_withheld_key_maintains_healthy_scope_throughput() {
    use std::sync::{Arc, Mutex, RwLock};
    use zero_rs_sim::{SimConfig, World};
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    };
    use zr_engine::Outcome;
    use zr_io::Clock;

    #[derive(Clone)]
    struct TenScopeApp {
        ns: NamespaceId,
        scopes: Arc<[KeyScopeId; 10]>,
        keys: Arc<RwLock<MultiScopeKeyRing<SimRng>>>,
        set_aside: Arc<Mutex<Vec<SetAside>>>,
    }

    #[derive(Clone, Debug)]
    struct TenCmd {
        scope_idx: usize,
        rid: u64,
        payload: Vec<u8>,
    }

    #[derive(Clone, Debug)]
    struct TenFact {
        scope_idx: usize,
        rid: u64,
        sealed: Vec<u8>,
    }

    impl App for TenScopeApp {
        type Command = TenCmd;
        type Query = ();
        type Fact = TenFact;
        type Reply = usize;
        type Answer = u64;
        type Rejection = String;
        type State = u64;

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            _state: &u64,
            cmd: &TenCmd,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<TenFact>,
        ) -> Result<usize, String> {
            let scope = self.scopes[cmd.scope_idx];
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            match ring.seal_record(
                self.ns,
                scope,
                cmd.rid,
                b"ten",
                &cmd.payload,
                &NoSaltResolver,
            ) {
                Ok(sealed) => {
                    facts.push(TenFact {
                        scope_idx: cmd.scope_idx,
                        rid: cmd.rid,
                        sealed,
                    });
                    Ok(cmd.scope_idx)
                }
                Err(err) => {
                    if let Some(aside) = err.as_set_aside() {
                        self.set_aside
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(aside);
                    }
                    Err(err.to_string())
                }
            }
        }

        fn apply(&self, state: &mut u64, fact: &TenFact, _ctx: &mut ApplyCtx<'_>) {
            let scope = self.scopes[fact.scope_idx];
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let plain = ring
                .open_record(Some(fact.rid), b"ten", &fact.sealed, &NoSaltResolver)
                .expect("healthy scope decrypts cleanly");
            assert_eq!(plain.len(), 64);
            let _ = scope;
            *state += 1;
        }

        fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &TenFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.push(fact.scope_idx as u8);
            out.extend_from_slice(&fact.rid.to_le_bytes());
            out.extend_from_slice(&(fact.sealed.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.sealed);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<TenFact>, CodecError> {
            if bytes.len() < 13 {
                return Err(CodecError::new("short fact"));
            }
            let scope_idx = usize::from(bytes[0]);
            let rid = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
            let slen = u32::from_le_bytes(bytes[9..13].try_into().unwrap()) as usize;
            if bytes.len() != 13 + slen {
                return Err(CodecError::new("len mismatch"));
            }
            Ok(DecodeOutcome::Value(TenFact {
                scope_idx,
                rid,
                sealed: bytes[13..].to_vec(),
            }))
        }

        fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&(*reply as u64).to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, CodecError> {
            let n = u64::from_le_bytes(bytes.try_into().map_err(|_| CodecError::new("reply len"))?);
            Ok(DecodeOutcome::Value(n as usize))
        }
    }

    let run_scenario = |withhold_tenth: bool| -> (u64, u64, u64, usize) {
        let master = SimRng::new(0x0415_0010);
        let key_rng = master.fork();
        let ns = NamespaceId::generate(&key_rng).unwrap();
        let mut ring = MultiScopeKeyRing::with_entropy(master.fork());
        let mut scope_arr = [KeyScopeId::new(1); 10];
        for (idx, slot) in scope_arr.iter_mut().enumerate() {
            let sc = KeyScopeId::new(1000 + idx as u128);
            let key = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
            ring.insert_aes256_key(ns, sc, 1, &key).unwrap();
            *slot = sc;
        }
        if withhold_tenth {
            ring.revoke_or_withhold(ns, scope_arr[9]);
        }
        let keys = Arc::new(RwLock::new(ring));
        let set_aside = Arc::new(Mutex::new(Vec::new()));
        let app = TenScopeApp {
            ns,
            scopes: Arc::new(scope_arr),
            keys: Arc::clone(&keys),
            set_aside: Arc::clone(&set_aside),
        };
        let mut world = World::new(
            app,
            SimConfig {
                seed: 0x0415_0010,
                segment_size: 64 * 1024,
                ..SimConfig::default()
            },
        )
        .unwrap();

        let start_ns = world.clock().now();
        let budget_ns = 10_000_000u64;
        let mut healthy_ok = 0u64;
        let mut tenth_ok = 0u64;
        let mut tenth_refused = 0u64;
        let mut rid = 1u64;

        while world.clock().now().saturating_sub(start_ns) < budget_ns {
            let mut batch_tokens = Vec::with_capacity(10);
            for scope_idx in 0..10usize {
                let tok = world.command(
                    format!("s{scope_idx}").as_bytes(),
                    None,
                    TenCmd {
                        scope_idx,
                        rid,
                        payload: vec![scope_idx as u8; 64],
                    },
                );
                batch_tokens.push((tok, scope_idx));
                rid += 1;
            }
            let outs = world.settle();
            for (tok, scope_idx) in batch_tokens {
                let out = outs.iter().find(|(t, _)| *t == tok).unwrap();
                if scope_idx < 9 {
                    assert!(
                        matches!(out.1, Outcome::Accepted { .. }),
                        "healthy scope {scope_idx} failed: {:?}",
                        out.1
                    );
                    healthy_ok += 1;
                } else if withhold_tenth {
                    assert!(
                        matches!(out.1, Outcome::Rejected(_)),
                        "withheld scope 9 must be refused, got {:?}",
                        out.1
                    );
                    tenth_refused += 1;
                } else {
                    assert!(matches!(out.1, Outcome::Accepted { .. }));
                    tenth_ok += 1;
                }
            }
        }

        let asides = set_aside.lock().unwrap().len();
        if withhold_tenth {
            assert_eq!(tenth_refused as usize, asides);
            assert!(keys.write().unwrap().restore_scope(ns, scope_arr[9]));
            let tok = world.command(
                b"s9",
                None,
                TenCmd {
                    scope_idx: 9,
                    rid,
                    payload: vec![9; 64],
                },
            );
            let outs = world.settle();
            assert!(
                outs.iter()
                    .any(|(t, o)| *t == tok && matches!(o, Outcome::Accepted { .. }))
            );
        } else {
            assert_eq!(asides, 0);
            assert!(tenth_ok > 0);
        }
        (healthy_ok, tenth_ok, tenth_refused, asides)
    };

    let (healthy_base, tenth_base, _, base_asides) = run_scenario(false);
    let (healthy_withheld, _, tenth_refused, withheld_asides) = run_scenario(true);
    assert_eq!(base_asides, 0);
    assert!(tenth_base > 0);
    assert!(tenth_refused > 0);
    assert_eq!(tenth_refused as usize, withheld_asides);
    assert!(healthy_base > 0);
    assert!(
        healthy_withheld >= (healthy_base * 85) / 100,
        "healthy throughput dropped: withheld={healthy_withheld}, baseline={healthy_base}"
    );
}

#[test]
fn withholding_one_of_ten_scopes_isolates_fault_while_nine_scopes_run_at_full_throughput() {
    let master_rng = SimRng::new(0x0310_105C);
    let key_rng = master_rng.fork();
    let ring_rng = master_rng.fork();

    let mut ring = MultiScopeKeyRing::with_entropy(ring_rng);
    let settings = test_settings();
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x7777, clock);
    let dir = disk.dir("shared-partition");

    const TOTAL_SCOPES: usize = 10;
    const WITHHELD_IDX: usize = 3;

    let mut scopes = Vec::with_capacity(TOTAL_SCOPES);
    for idx in 0..TOTAL_SCOPES {
        let ns = NamespaceId::new((idx as u128 / 3) + 1);
        let sc = KeyScopeId::new((idx as u128) + 100);
        let k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        ring.insert_aes256_key(ns, sc, 1, &k1).unwrap();
        scopes.push(BlockScope::new(ns, sc));
    }

    // Build initial gen-1 runs and WAL entries for all 10 scopes on the shared partition.
    let mut initial_runs = Vec::with_capacity(TOTAL_SCOPES);
    let mut wal_records: Vec<(usize, u64, Vec<u8>, Vec<u8>)> = Vec::new();
    for (idx, &scope) in scopes.iter().enumerate() {
        let id = FileId::new(1, 0, idx as u32).unwrap();
        let mut b = RunBuilder::with_capacity(run_spec(id, 0, 1, 10, Vec::new()), &settings, 16384);
        for k_idx in 0..10u64 {
            let rid = (idx as u64) * 100 + k_idx + 1;
            let k = table_key(&format!("s{idx:02}/k{k_idx:04}"));
            let payload = format!("scope-{idx}-val-{k_idx}");
            let sealed_rec = ring
                .seal_record(
                    scope.namespace_id,
                    scope.key_scope,
                    rid,
                    &k,
                    payload.as_bytes(),
                    &NoSaltResolver,
                )
                .unwrap();
            wal_records.push((idx, rid, k.clone(), sealed_rec.clone()));
            b.add(Op::Put, &k, &sealed_rec).unwrap();
        }
        let run = b.finish_sealed(scope, &ring).unwrap();
        run.write_to_dir(&*dir, &format!("scope_{idx}_g1.srun"))
            .unwrap();
        initial_runs.push(run);
    }

    // Rotate all 10 scopes to gen 2 and raise floor to 2.
    for &scope in &scopes {
        let k2 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        assert_eq!(
            ring.rotate_key(scope.namespace_id, scope.key_scope, ALG_AES_256_GCM, &k2)
                .unwrap(),
            2
        );
        ring.raise_floor(scope.namespace_id, scope.key_scope, 2)
            .unwrap();
    }

    // Withhold ONLY scope #3 (1 of 10).
    let withheld_scope = scopes[WITHHELD_IDX];
    ring.revoke_or_withhold(withheld_scope.namespace_id, withheld_scope.key_scope);

    // 1. Live write path across all 10 scopes: 9 succeed, withheld scope goes to SetAside::Withheld.
    let mut write_set_aside = Vec::new();
    let mut live_writes_ok = 0usize;
    for (idx, &scope) in scopes.iter().enumerate() {
        let k = table_key(&format!("s{idx:02}/live"));
        let res = ring.seal_record(
            scope.namespace_id,
            scope.key_scope,
            9000 + idx as u64,
            &k,
            b"live-write",
            &NoSaltResolver,
        );
        if idx == WITHHELD_IDX {
            let err = res.expect_err("withheld scope must refuse new writes");
            assert_eq!(
                err,
                SealOpenError::KeyWithheld {
                    namespace_id: withheld_scope.namespace_id,
                    key_scope: withheld_scope.key_scope,
                    key_gen: 2,
                }
            );
            write_set_aside.push(err.as_set_aside().expect("maps to SetAside::Withheld"));
        } else {
            let sealed = res.expect("healthy scope must write without error");
            assert_eq!(
                ring.open_record(Some(9000 + idx as u64), &k, &sealed, &NoSaltResolver)
                    .unwrap(),
                b"live-write"
            );
            live_writes_ok += 1;
        }
    }
    assert_eq!(live_writes_ok, 9);
    assert_eq!(write_set_aside.len(), 1);
    assert_eq!(
        write_set_aside[0],
        SetAside::Withheld {
            namespace_id: withheld_scope.namespace_id,
            key_scope: withheld_scope.key_scope,
            key_gen: 2,
        }
    );

    // 2. Read & prefix-scan path across all 10 scopes: 9 read cleanly, scope #3 returns KeyWithheld.
    let mut reads_ok = 0usize;
    for (idx, run) in initial_runs.iter().enumerate() {
        let opened = SealedRun::open(run, &ring);
        if idx == WITHHELD_IDX {
            let err = opened.err().expect("withheld scope open must fail");
            assert!(matches!(
                err,
                SealedRunError::Seal(BlockSealError::KeyWithheld {
                    namespace_id,
                    key_scope,
                    key_gen: 1,
                }) if namespace_id == withheld_scope.namespace_id
                    && key_scope == withheld_scope.key_scope
            ));
            assert_eq!(
                err.as_set_aside(),
                Some(SetAside::Withheld {
                    namespace_id: withheld_scope.namespace_id,
                    key_scope: withheld_scope.key_scope,
                    key_gen: 1,
                })
            );
        } else {
            let run_handle = opened.expect("healthy scope open must succeed");
            let scanned = run_handle
                .scan_prefix(&table_key(&format!("s{idx:02}/")))
                .unwrap();
            assert_eq!(scanned.len(), 10);
            reads_ok += 1;
        }
    }
    assert_eq!(reads_ok, 9);

    // 3. Interleaved WAL replay across all 10 scopes: 90 decrypted, 10 set aside, 0 failures.
    let wal_entries: Vec<WalSealedEntry<'_>> = wal_records
        .iter()
        .map(|(_, rid, aad, sealed)| WalSealedEntry {
            record_id: *rid,
            extra_aad: aad,
            sealed,
        })
        .collect();
    let wal_report = ring
        .replay_wal_batch(&wal_entries, &NoSaltResolver)
        .unwrap();
    assert_eq!(wal_report.decrypted.len(), 90);
    assert!(wal_report.erased.is_empty());
    assert_eq!(wal_report.set_aside.len(), 10);
    for aside in &wal_report.set_aside {
        assert_eq!(
            *aside,
            SetAside::Withheld {
                namespace_id: withheld_scope.namespace_id,
                key_scope: withheld_scope.key_scope,
                key_gen: 1,
            }
        );
    }

    // 4. Batch compaction across all 10 scopes: 9 scopes re-encrypt to gen 2 with zero errors,
    //    while scope #3 is placed cleanly into SetAside::Withheld.
    let jobs: Vec<ScopeCompactionJob<'_>> = initial_runs
        .iter()
        .enumerate()
        .map(|(idx, run)| ScopeCompactionJob {
            inputs: vec![run],
            spec: run_spec(
                FileId::new(2, 1, idx as u32).unwrap(),
                1,
                1,
                10,
                vec![run.id],
            ),
            opts: SealedCompactionOptions::default(),
        })
        .collect();
    let batch = compact_scopes_with_set_aside(jobs, &settings, &ring).unwrap();
    assert_eq!(batch.compacted.len(), 9);
    assert_eq!(batch.set_aside.len(), 1);
    assert_eq!(
        batch.set_aside[0],
        SetAside::Withheld {
            namespace_id: withheld_scope.namespace_id,
            key_scope: withheld_scope.key_scope,
            key_gen: 2,
        }
    );
    for (comp_scope, outcome) in &batch.compacted {
        assert_ne!(*comp_scope, withheld_scope);
        assert!(outcome.reencrypted);
        assert_eq!(outcome.output_key_gen, 2);
        let out_run = outcome.output.as_ref().unwrap();
        assert!(!out_run.needs_reencrypt(&ring).unwrap());
    }

    // 5. Restore the withheld scope and verify all deferred work succeeds cleanly.
    assert!(ring.restore_scope(withheld_scope.namespace_id, withheld_scope.key_scope));
    let restored_run = SealedRun::open(&initial_runs[WITHHELD_IDX], &ring).unwrap();
    let restored_entries = restored_run
        .scan_prefix(&table_key(&format!("s{WITHHELD_IDX:02}/")))
        .unwrap();
    assert_eq!(restored_entries.len(), 10);

    let retry_batch = compact_scopes_with_set_aside(
        vec![ScopeCompactionJob {
            inputs: vec![&initial_runs[WITHHELD_IDX]],
            spec: run_spec(
                FileId::new(3, 1, 0).unwrap(),
                1,
                1,
                10,
                vec![initial_runs[WITHHELD_IDX].id],
            ),
            opts: SealedCompactionOptions::default(),
        }],
        &settings,
        &ring,
    )
    .unwrap();
    assert!(retry_batch.set_aside.is_empty());
    assert_eq!(retry_batch.compacted.len(), 1);
    assert_eq!(retry_batch.compacted[0].1.output_key_gen, 2);
}

mod runtime_sim {
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};

    use zr_base::{Entropy, KeyScopeId, NamespaceId, SimRng};
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn, PartitionId, QueryCtx,
        ReadSet, SnapshotCtx, TableId, TableSpec,
    };
    use zr_engine::Outcome;
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_runtime::{DirStorage, Runtime};
    use zr_seal::{
        ALG_AES_256_GCM, DURABLE_SALT_FILE, DirSaltStore, MULTI_SCOPE_KEY_LEN, MultiScopeKeyRing,
        MultiScopeReadError, MultiScopeSealed, SaltLookup, SaltResolver, SealOpenError,
    };
    use zr_state::DiskStoreConfig;
    use zr_state::merge::DeviceMeasureMode;
    use zr_state::sealed_block::{BlockScope, SetAside};

    const APP_TABLE: TableId = TableId(1);
    const WAIT: Duration = Duration::from_secs(10);

    #[derive(Clone, Debug)]
    enum SealedSimCmd {
        Put {
            record_id: u64,
            key: Vec<u8>,
            value: Vec<u8>,
        },
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SealedSimFact {
        record_id: u64,
        key: Vec<u8>,
        value: Vec<u8>,
    }

    #[derive(Clone, Debug)]
    struct SealedSimQuery {
        key: Vec<u8>,
    }

    #[derive(Clone)]
    struct RawTableApp {
        tables: Arc<[TableSpec]>,
        keys: Arc<RwLock<MultiScopeKeyRing<SimRng>>>,
        salts: Arc<DirSaltStore>,
    }

    impl App for RawTableApp {
        type Command = SealedSimCmd;
        type Query = SealedSimQuery;
        type Fact = SealedSimFact;
        type Reply = u64;
        type Answer = Result<Option<Vec<u8>>, SealOpenError>;
        type Rejection = String;
        type State = u64;

        fn tables(&self) -> &[TableSpec] {
            &self.tables
        }

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn prefetch(&self, cmd: &SealedSimCmd, _key: &[u8], reads: &mut ReadSet) {
            match cmd {
                SealedSimCmd::Put { key, .. } => reads.key(APP_TABLE, key),
            }
        }

        fn prefetch_query(&self, query: &SealedSimQuery, _key: &[u8], reads: &mut ReadSet) {
            reads.key(APP_TABLE, &query.key);
        }

        fn decide(
            &self,
            state: &u64,
            command: &SealedSimCmd,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<SealedSimFact>,
        ) -> Result<u64, String> {
            match command {
                SealedSimCmd::Put {
                    record_id,
                    key,
                    value,
                } => {
                    facts.push(SealedSimFact {
                        record_id: *record_id,
                        key: key.clone(),
                        value: value.clone(),
                    });
                    Ok(state + 1)
                }
            }
        }

        fn apply(&self, state: &mut u64, fact: &SealedSimFact, ctx: &mut ApplyCtx<'_>) {
            *state = state.saturating_add(1);
            ctx.store.put(APP_TABLE, &fact.key, &fact.value);
        }

        fn query(
            &self,
            _state: &u64,
            query: &SealedSimQuery,
            ctx: &QueryCtx<'_>,
        ) -> Result<Option<Vec<u8>>, SealOpenError> {
            let Ok(opt) = ctx.store.get(APP_TABLE, &query.key) else {
                return Ok(None);
            };
            let Some(raw) = opt else {
                return Ok(None);
            };
            let aad = zr_state::disk::encode_key(APP_TABLE, &query.key);
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            ring.open_record(None, &aad, raw, &*self.salts).map(Some)
        }

        fn encode_fact(&self, fact: &SealedSimFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.record_id.to_le_bytes());
            out.extend_from_slice(&(fact.key.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.key);
            out.extend_from_slice(&(fact.value.len() as u32).to_le_bytes());
            out.extend_from_slice(&fact.value);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<SealedSimFact>, CodecError> {
            if bytes.len() < 16 {
                return Err(CodecError::new("truncated fact header"));
            }
            let record_id = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let klen = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            if bytes.len() < 16 + klen {
                return Err(CodecError::new("truncated fact key"));
            }
            let key = bytes[12..12 + klen].to_vec();
            let vlen = u32::from_le_bytes(bytes[12 + klen..16 + klen].try_into().unwrap()) as usize;
            if bytes.len() != 16 + klen + vlen {
                return Err(CodecError::new("fact length mismatch"));
            }
            let value = bytes[16 + klen..].to_vec();
            Ok(DecodeOutcome::Value(SealedSimFact {
                record_id,
                key,
                value,
            }))
        }

        fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("reply length"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
        }

        fn snapshot(&self, state: &u64, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            out.extend_from_slice(&state.to_le_bytes());
            true
        }

        fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<u64, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("snapshot length"))?;
            Ok(u64::from_le_bytes(arr))
        }
    }

    fn routing_token(ns: NamespaceId, scope: KeyScopeId) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&ns.to_be_bytes());
        out.extend_from_slice(&scope.to_be_bytes());
        out
    }

    fn record_id_for_key(user_key: &[u8]) -> u64 {
        // Deterministic stable 64-bit record id from the user key suffix.
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in user_key {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        if h == 0 { 1 } else { h }
    }

    fn build_sealed_app(
        keys: Arc<RwLock<MultiScopeKeyRing<SimRng>>>,
        salts: Arc<DirSaltStore>,
        default_scope: BlockScope,
    ) -> Arc<MultiScopeSealed<RawTableApp, DirSaltStore, SimRng>> {
        let raw = RawTableApp {
            tables: Arc::from([TableSpec::records(APP_TABLE, "app")]),
            keys: Arc::clone(&keys),
            salts: Arc::clone(&salts),
        };
        Arc::new(
            MultiScopeSealed::new(raw, keys, salts, default_scope)
                .with_table_record_fn(|_table, user_key, routing_scope| {
                    (routing_scope, record_id_for_key(user_key))
                })
                .with_fact_record_id_fn(|fact: &SealedSimFact| fact.record_id)
                .with_withheld_rejection_fn(|aside| format!("withheld: {aside:?}")),
        )
    }

    fn disk_cfg() -> DiskStoreConfig {
        let mut dcfg = DiskStoreConfig {
            stated_device_rate: Some(500 << 20),
            device_measure: DeviceMeasureMode::Never,
            block_cache_bytes: Some(4 << 20),
            cache_account_bytes: 8 << 20,
            cache_shards: 4,
            read_back_through_cache: true,
            explicit_merge_threads: Some(2),
            ..DiskStoreConfig::default()
        };
        dcfg.settings.block_size = 4096;
        dcfg.settings.table_bytes = 2048;
        dcfg.settings.snapshot_every = 20;
        dcfg.settings.tier_ratio = 2;
        dcfg
    }

    fn start_sealed_runtime(
        disk: &SimDisk,
        clock: &SimClock,
        app: Arc<MultiScopeSealed<RawTableApp, DirSaltStore, SimRng>>,
        block_scope: BlockScope,
    ) -> Runtime<MultiScopeSealed<RawTableApp, DirSaltStore, SimRng>> {
        let sealing = app.disk_sealing(block_scope);
        let storage = DirStorage::new(disk.dir("rt"));
        Runtime::builder(app)
            .storage(storage)
            .clock(Arc::new(clock.clone()))
            .partitions(1)
            .configure(|cfg| {
                cfg.snapshot_every = 20;
                cfg.snapshot_on_shutdown = false;
                cfg.disk_state = Some(disk_cfg());
                cfg.publish_gap = Duration::from_millis(1);
                cfg.publish_floor = Duration::from_micros(200);
                // Keep Engine's hot table cache tiny so cold keys also exercise DiskStore loads.
                cfg.engine.state_table_bytes = 1024;
            })
            .disk_state_sealing(sealing)
            .start()
            .expect("start sealed disk_state Runtime")
    }

    #[derive(Default, Debug)]
    struct DiskScanSummary {
        run_files: usize,
        intent_files: usize,
        seal_files: usize,
        wal_seg_files: usize,
    }

    fn scan_sim_disk_for_plaintext(disk: &SimDisk, forbidden: &[&[u8]]) -> DiskScanSummary {
        let mut summary = DiskScanSummary::default();
        for dir_path in [
            "rt",
            "rt/state-device",
            "rt/p0000",
            "rt/p0000/log",
            "rt/p0000/snap",
            "rt/p0000/state",
            "rt/p0000/state/exports",
            "salts",
        ] {
            let dir = disk.dir(dir_path);
            let mut names = dir.list().expect("list SimDisk dir");
            names.sort();
            for name in names {
                let full = format!("{dir_path}/{name}");
                let Ok(file) = dir.open(&name) else {
                    continue;
                };
                let len = usize::try_from(file.len().expect("file len")).expect("usize len");
                let mut bytes = vec![0u8; len];
                if len > 0 {
                    let n = file.read_at(0, &mut bytes).expect("read raw file");
                    bytes.truncate(n);
                }
                if name.ends_with(".run") {
                    summary.run_files += 1;
                } else if name.ends_with(".intent") {
                    summary.intent_files += 1;
                } else if name.ends_with(".seal") {
                    summary.seal_files += 1;
                } else if name.ends_with(".seg") {
                    summary.wal_seg_files += 1;
                }
                for &needle in forbidden {
                    assert!(
                        !super::contains_subslice(&bytes, needle),
                        "plaintext byte sequence {:?} leaked on SimDisk inside {full}",
                        String::from_utf8_lossy(needle)
                    );
                }
            }
        }
        summary
    }

    #[test]
    fn runtime_disk_state_sealing_crash_restart_no_plaintext_withheld_and_record_erased() {
        let master_rng = SimRng::new(0x0352_5EA1);
        let key_rng = master_rng.fork();
        let salt_rng = master_rng.fork();
        let ring_rng = master_rng.fork();

        let clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(0x0352_D15C, clock.clone());
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });

        let part_ns = NamespaceId::generate(&key_rng).unwrap();
        let part_ks = KeyScopeId::generate(&key_rng).unwrap();
        let part_block_scope = BlockScope::new(part_ns, part_ks);

        let ns_a = NamespaceId::generate(&key_rng).unwrap();
        let ks_a = KeyScopeId::generate(&key_rng).unwrap();
        let ns_b = NamespaceId::generate(&key_rng).unwrap();
        let ks_b = KeyScopeId::generate(&key_rng).unwrap();
        let ns_c = NamespaceId::generate(&key_rng).unwrap();
        let ks_c = KeyScopeId::generate(&key_rng).unwrap();

        let part_k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        let a_k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        let a_k2 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        let b_k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
        let c_k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();

        let make_ring = |withhold_c: bool, rotated_a: bool| {
            let mut ring = MultiScopeKeyRing::with_entropy(ring_rng.fork());
            ring.insert_aes256_key(part_ns, part_ks, 1, &part_k1)
                .unwrap();
            ring.insert_aes256_key(ns_a, ks_a, 1, &a_k1).unwrap();
            if rotated_a {
                ring.rotate_key(ns_a, ks_a, ALG_AES_256_GCM, &a_k2).unwrap();
                ring.raise_floor(ns_a, ks_a, 2).unwrap();
            }
            ring.insert_aes256_key(ns_b, ks_b, 1, &b_k1).unwrap();
            ring.insert_aes256_key(ns_c, ks_c, 1, &c_k1).unwrap();
            if withhold_c {
                ring.revoke_or_withhold(ns_c, ks_c);
            }
            Arc::new(RwLock::new(ring))
        };

        let salts = Arc::new(DirSaltStore::open(disk.dir("salts")).expect("open DirSaltStore"));
        let keys = make_ring(false, false);
        let app = build_sealed_app(Arc::clone(&keys), Arc::clone(&salts), part_block_scope);

        let rt = start_sealed_runtime(&disk, &clock, Arc::clone(&app), part_block_scope);
        let handle = rt.handle();

        let route_a = routing_token(ns_a, ks_a);
        let route_b = routing_token(ns_b, ks_b);
        let route_c = routing_token(ns_c, ks_c);

        // 1. Write records across all three scopes, forcing L0 run flushes and checkpoints.
        let mut last_lsn = Lsn::ZERO;
        for i in 0..24usize {
            let k = format!("secret-table-key-alpha-{i:02}").into_bytes();
            let v = format!("secret-table-val-alpha-{i:02}-{}", "A".repeat(96)).into_bytes();
            let rec_id = record_id_for_key(&k);
            salts.provision(ns_a, ks_a, rec_id, &salt_rng).unwrap();
            match handle
                .command(
                    route_a.clone(),
                    SealedSimCmd::Put {
                        record_id: rec_id,
                        key: k,
                        value: v,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("alpha command timeout"))
            {
                Outcome::Accepted { position, .. } => last_lsn = position.lsn,
                other => panic!("unexpected alpha outcome: {other:?}"),
            }
        }

        let mut erased_key_b = Vec::new();
        let mut erased_rec_id_b = 0u64;
        let mut erased_raw_salt = [0u8; 32];
        for i in 0..8usize {
            let k = format!("secret-table-key-bravo-{i:02}").into_bytes();
            let v = format!("secret-table-val-bravo-{i:02}-{}", "B".repeat(96)).into_bytes();
            let rec_id = record_id_for_key(&k);
            salts.provision(ns_b, ks_b, rec_id, &salt_rng).unwrap();
            if i == 0 {
                erased_key_b = k.clone();
                erased_rec_id_b = rec_id;
                let SaltLookup::Present(raw) = salts.resolve_salt(ns_b, ks_b, rec_id) else {
                    panic!("expected active provisioned salt");
                };
                erased_raw_salt = raw;
            }
            match handle
                .command(
                    route_b.clone(),
                    SealedSimCmd::Put {
                        record_id: rec_id,
                        key: k,
                        value: v,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("bravo command timeout"))
            {
                Outcome::Accepted { position, .. } => last_lsn = position.lsn,
                other => panic!("unexpected bravo outcome: {other:?}"),
            }
        }

        for i in 0..4usize {
            let k = format!("secret-table-key-charlie-{i:02}").into_bytes();
            let v = format!("secret-table-val-charlie-{i:02}-{}", "C".repeat(80)).into_bytes();
            let rec_id = record_id_for_key(&k);
            salts.provision(ns_c, ks_c, rec_id, &salt_rng).unwrap();
            match handle
                .command(
                    route_c.clone(),
                    SealedSimCmd::Put {
                        record_id: rec_id,
                        key: k,
                        value: v,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("charlie command timeout"))
            {
                Outcome::Accepted { position, .. } => last_lsn = position.lsn,
                other => panic!("unexpected charlie outcome: {other:?}"),
            }
        }

        // Rotate alpha to key gen 2 + raise floor and write more alpha rows so compaction runs.
        {
            let mut ring = keys.write().unwrap_or_else(|e| e.into_inner());
            let g2 = ring.rotate_key(ns_a, ks_a, ALG_AES_256_GCM, &a_k2).unwrap();
            assert_eq!(g2, 2);
            ring.raise_floor(ns_a, ks_a, 2).unwrap();
        }
        for i in 24..36usize {
            let k = format!("secret-table-key-alpha-{i:02}").into_bytes();
            let v = format!("secret-table-val-alpha-{i:02}-{}", "R".repeat(96)).into_bytes();
            let rec_id = record_id_for_key(&k);
            salts.provision(ns_a, ks_a, rec_id, &salt_rng).unwrap();
            match handle
                .command(
                    route_a.clone(),
                    SealedSimCmd::Put {
                        record_id: rec_id,
                        key: k,
                        value: v,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("alpha gen2 command timeout"))
            {
                Outcome::Accepted { position, .. } => last_lsn = position.lsn,
                other => panic!("unexpected alpha gen2 outcome: {other:?}"),
            }
        }

        // Wait until DiskStore standby catches up to `last_lsn` and seals at least one run/checkpoint.
        let reader = handle.reader(0).expect("partition 0 reader");
        let _ = reader
            .wait(last_lsn, Duration::from_secs(5))
            .expect("reader caught up to last_lsn");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if rt
                .disk_store_health(0)
                .is_some_and(|h| h.floor >= 16 && h.frozen_tables == 0 && h.runs_owed == 0)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let health = rt.disk_store_health(0).expect("disk store health");
        assert!(
            health.sealed_frontier >= 1 && health.floor >= 16,
            "expected sealed checkpoint and runs on SimDisk, got {health:?}"
        );

        // Append one uncheckpointed charlie WAL record after the checkpoint so post-crash WAL
        // replay also exercises withheld-scope isolation.
        {
            let k = b"secret-table-key-charlie-tail".to_vec();
            let v = b"secret-table-val-charlie-tail".to_vec();
            let rec_id = record_id_for_key(&k);
            salts.provision(ns_c, ks_c, rec_id, &salt_rng).unwrap();
            match handle
                .command(
                    route_c.clone(),
                    SealedSimCmd::Put {
                        record_id: rec_id,
                        key: k,
                        value: v,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("charlie tail command"))
            {
                Outcome::Accepted { .. } => {}
                other => panic!("unexpected charlie tail outcome: {other:?}"),
            }
        }

        // 2. Wipe bravo record 0's sub_salt durably on SimDisk.
        assert!(salts.erase(ns_b, ks_b, erased_rec_id_b).unwrap());
        assert_eq!(
            salts.resolve_salt(ns_b, ks_b, erased_rec_id_b),
            SaltLookup::Erased
        );
        let raw_salt_file = disk
            .read_file("salts", DURABLE_SALT_FILE)
            .expect("salts.zrs exists on SimDisk");
        assert!(
            !super::contains_subslice(&raw_salt_file, &erased_raw_salt),
            "wiped 32-byte sub_salt must not remain anywhere in salts.zrs"
        );

        // 3. Withhold charlie and verify only charlie's work is set aside while alpha & bravo
        //    continue reading and writing normally.
        {
            let mut ring = keys.write().unwrap_or_else(|e| e.into_inner());
            ring.revoke_or_withhold(ns_c, ks_c);
        }
        let withheld_key = b"secret-table-key-charlie-blocked".to_vec();
        let withheld_rec = record_id_for_key(&withheld_key);
        salts
            .provision(ns_c, ks_c, withheld_rec, &salt_rng)
            .unwrap();
        let rejected = handle
            .command(
                route_c.clone(),
                SealedSimCmd::Put {
                    record_id: withheld_rec,
                    key: withheld_key,
                    value: b"secret-table-val-charlie-blocked".to_vec(),
                },
            )
            .wait_timeout(WAIT)
            .unwrap_or_else(|_| panic!("withheld command response"));
        assert!(
            matches!(rejected, Outcome::Rejected(_)),
            "withheld scope command must be isolated, got {rejected:?}"
        );
        let asides = rt.disk_store_set_aside(0).expect("set aside list");
        assert!(
            asides.iter().all(|a| matches!(
                a,
                SetAside::Withheld {
                    namespace_id,
                    key_scope,
                    ..
                } if *namespace_id == ns_c && *key_scope == ks_c
            )) && !asides.is_empty(),
            "only withheld charlie scope should be set aside, got {asides:?}"
        );

        // Sibling alpha write still succeeds immediately while charlie is withheld.
        let live_alpha_key = b"secret-table-key-alpha-live".to_vec();
        let live_alpha_val = b"secret-table-val-alpha-live".to_vec();
        let live_alpha_rec = record_id_for_key(&live_alpha_key);
        salts
            .provision(ns_a, ks_a, live_alpha_rec, &salt_rng)
            .unwrap();
        match handle
            .command(
                route_a.clone(),
                SealedSimCmd::Put {
                    record_id: live_alpha_rec,
                    key: live_alpha_key.clone(),
                    value: live_alpha_val.clone(),
                },
            )
            .wait_timeout(WAIT)
            .unwrap_or_else(|_| panic!("live alpha command"))
        {
            Outcome::Accepted { position, .. } => last_lsn = position.lsn,
            other => panic!("expected live alpha Accepted, got {other:?}"),
        }

        // Wait for reader to catch up and verify RecordErased surfaces on BOTH product read paths:
        // (a) Engine QueryCtx path (`handle.query`) and (b) DiskStore reader View (`handle.reader`).
        let view = reader
            .wait(last_lsn, Duration::from_secs(5))
            .expect("reader caught up after live alpha write");
        match handle
            .query(
                route_b.clone(),
                SealedSimQuery {
                    key: erased_key_b.clone(),
                },
            )
            .wait_timeout(WAIT)
            .unwrap_or_else(|_| panic!("query erased bravo key"))
        {
            Outcome::Answer { answer, .. } => assert_eq!(
                answer,
                Err(SealOpenError::RecordErased {
                    namespace_id: ns_b,
                    key_scope: ks_b,
                    record_id: erased_rec_id_b,
                })
            ),
            other => panic!("unexpected query outcome: {other:?}"),
        }
        assert_eq!(
            app.read_view(&view, APP_TABLE, &erased_key_b),
            Err(MultiScopeReadError::Seal(SealOpenError::RecordErased {
                namespace_id: ns_b,
                key_scope: ks_b,
                record_id: erased_rec_id_b,
            }))
        );
        // Sibling bravo record 1 and alpha record 0 read back cleanly.
        let bravo_k1 = b"secret-table-key-bravo-01".to_vec();
        let expected_b1 = format!("secret-table-val-bravo-01-{}", "B".repeat(96)).into_bytes();
        assert_eq!(
            app.read_view(&view, APP_TABLE, &bravo_k1),
            Ok(Some(expected_b1.clone()))
        );
        drop(view);

        // 4. Scan SimDisk before crash: zero plaintext keys or values in any .run, .intent,
        //    .seal, or .seg file.
        let forbidden: &[&[u8]] = &[b"secret-table-key-", b"secret-table-val-", &erased_raw_salt];
        let pre_crash_scan = scan_sim_disk_for_plaintext(&disk, forbidden);
        assert!(
            pre_crash_scan.run_files >= 1
                && pre_crash_scan.intent_files >= 1
                && pre_crash_scan.seal_files >= 1
                && pre_crash_scan.wal_seg_files >= 1,
            "expected .run, .intent, .seal, and .seg files on SimDisk before crash: {pre_crash_scan:?}"
        );

        // 5. Simulate an abrupt power-cut crash on SimDisk (removing any clean `closed` marker
        //    and discarding unsynced writes via `disk.crash()`), then reopen DirSaltStore and
        //    Runtime from the crashed SimDisk with charlie still withheld.
        rt.shutdown();
        let _ = disk.dir("rt/p0000/log").remove("closed");
        disk.dir("rt/p0000/log").sync().unwrap();
        disk.crash();
        assert!(
            !disk
                .durable_names("rt/p0000/log")
                .contains(&"closed".to_string()),
            "crashed WAL must recover without a clean closed marker"
        );

        let post_crash_scan = scan_sim_disk_for_plaintext(&disk, forbidden);
        assert!(
            post_crash_scan.run_files >= 1 && post_crash_scan.wal_seg_files >= 1,
            "expected .run and .seg files after SimDisk::crash(): {post_crash_scan:?}"
        );

        let salts2 = Arc::new(
            DirSaltStore::open(disk.dir("salts")).expect("reopen DirSaltStore after crash"),
        );
        assert_eq!(
            salts2.resolve_salt(ns_b, ks_b, erased_rec_id_b),
            SaltLookup::Erased
        );
        let keys2 = make_ring(true, true);
        let app2 = build_sealed_app(Arc::clone(&keys2), Arc::clone(&salts2), part_block_scope);

        let rt2 = start_sealed_runtime(&disk, &clock, Arc::clone(&app2), part_block_scope);
        let handle2 = rt2.handle();
        let reader2 = handle2.reader(0).expect("partition 0 reader after restart");
        let view2 = reader2
            .wait(last_lsn, Duration::from_secs(5))
            .expect("reader caught up after crash recovery");

        // 6. Verify surviving records, withheld-scope isolation, and RecordErased after restart.
        for &idx in &[0usize, 15, 30] {
            let k = format!("secret-table-key-alpha-{idx:02}").into_bytes();
            let fill = if idx < 24 { "A" } else { "R" };
            let expected =
                format!("secret-table-val-alpha-{idx:02}-{}", fill.repeat(96)).into_bytes();
            match handle2
                .query(route_a.clone(), SealedSimQuery { key: k.clone() })
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("post-crash alpha query"))
            {
                Outcome::Answer { answer, .. } => assert_eq!(answer, Ok(Some(expected.clone()))),
                other => panic!("unexpected post-crash alpha query outcome: {other:?}"),
            }
            assert_eq!(app2.read_view(&view2, APP_TABLE, &k), Ok(Some(expected)));
        }
        assert_eq!(
            app2.read_view(&view2, APP_TABLE, &live_alpha_key),
            Ok(Some(live_alpha_val))
        );
        assert_eq!(
            app2.read_view(&view2, APP_TABLE, &bravo_k1),
            Ok(Some(expected_b1))
        );

        // Wiped salt still surfaces as RecordErased on both product read paths after restart.
        match handle2
            .query(
                route_b,
                SealedSimQuery {
                    key: erased_key_b.clone(),
                },
            )
            .wait_timeout(WAIT)
            .unwrap_or_else(|_| panic!("post-crash erased query"))
        {
            Outcome::Answer { answer, .. } => assert_eq!(
                answer,
                Err(SealOpenError::RecordErased {
                    namespace_id: ns_b,
                    key_scope: ks_b,
                    record_id: erased_rec_id_b,
                })
            ),
            other => panic!("unexpected post-crash erased query outcome: {other:?}"),
        }
        assert_eq!(
            app2.read_view(&view2, APP_TABLE, &erased_key_b),
            Err(MultiScopeReadError::Seal(SealOpenError::RecordErased {
                namespace_id: ns_b,
                key_scope: ks_b,
                record_id: erased_rec_id_b,
            }))
        );
        drop(view2);

        // Withheld charlie scope remains isolated in SetAside::Withheld after WAL replay/restart,
        // post-restart charlie commands remain rejected without stalling alpha, and post-restart
        // alpha writes continue succeeding and leaving zero plaintext on disk.
        let replay_asides = rt2
            .disk_store_set_aside(0)
            .expect("post-crash replay set aside");
        assert!(
            replay_asides.iter().all(|a| matches!(
                a,
                SetAside::Withheld {
                    namespace_id,
                    key_scope,
                    ..
                } if *namespace_id == ns_c && *key_scope == ks_c
            )) && !replay_asides.is_empty(),
            "post-crash WAL replay set-aside must contain only withheld charlie scope: {replay_asides:?}"
        );
        let post_c_key = b"secret-table-key-charlie-post-crash".to_vec();
        let post_c_rec = record_id_for_key(&post_c_key);
        salts2.provision(ns_c, ks_c, post_c_rec, &salt_rng).unwrap();
        let post_c_out = handle2
            .command(
                route_c,
                SealedSimCmd::Put {
                    record_id: post_c_rec,
                    key: post_c_key,
                    value: b"secret-table-val-charlie-post-crash".to_vec(),
                },
            )
            .wait_timeout(WAIT)
            .unwrap_or_else(|_| panic!("post-crash withheld charlie command"));
        assert!(
            matches!(post_c_out, Outcome::Rejected(_)),
            "post-crash withheld charlie command must be rejected, got {post_c_out:?}"
        );

        let post_key = b"secret-table-key-alpha-post-crash".to_vec();
        let post_val = b"secret-table-val-alpha-post-crash".to_vec();
        let post_rec = record_id_for_key(&post_key);
        salts2.provision(ns_a, ks_a, post_rec, &salt_rng).unwrap();
        assert!(matches!(
            handle2
                .command(
                    route_a,
                    SealedSimCmd::Put {
                        record_id: post_rec,
                        key: post_key,
                        value: post_val,
                    },
                )
                .wait_timeout(WAIT)
                .unwrap_or_else(|_| panic!("post-crash alpha write")),
            Outcome::Accepted { .. }
        ));
        let post_asides = rt2.disk_store_set_aside(0).expect("post-crash set aside");
        assert!(
            post_asides.iter().all(|a| matches!(
                a,
                SetAside::Withheld {
                    namespace_id,
                    key_scope,
                    ..
                } if *namespace_id == ns_c && *key_scope == ks_c
            )) && !post_asides.is_empty(),
            "post-crash set-aside must contain only withheld charlie scope: {post_asides:?}"
        );

        let final_scan = scan_sim_disk_for_plaintext(&disk, forbidden);
        assert!(final_scan.run_files >= 1 && final_scan.wal_seg_files >= 1);
        rt2.shutdown();
    }
}
