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
fn sub_salt_wipe_returns_record_erased_across_wal_replay_and_compaction_preserving_sorted_scans() {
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

    let k1 = key_rng.array::<MULTI_SCOPE_KEY_LEN>().unwrap();
    ring.insert_aes256_key(ns, scope_id, 1, &k1).unwrap();

    // Record both a simulated WAL stream and two sorted zr-state runs across two key generations.
    let mut wal_storage: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::new();

    let id1 = FileId::new(1, 0, 0).unwrap();
    let mut b1 = RunBuilder::with_capacity(run_spec(id1, 0, 1, 20, Vec::new()), &settings, 32768);
    for i in 0..20u64 {
        let record_id = 1 + i;
        let k = table_key(&format!("user/{i:04}"));
        salts.provision(ns, scope_id, record_id, &salt_rng).unwrap();
        let plain = format!("user-payload-{i:04}");
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        wal_storage.push((record_id, k.clone(), sealed_val.clone()));
        b1.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run1 = b1.finish_sealed(scope, &ring).unwrap();

    // Rotate to generation 2 for the second run.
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
        let plain = format!("order-payload-{i:04}");
        let sealed_val = ring
            .seal_record(ns, scope_id, record_id, &k, plain.as_bytes(), &salts)
            .unwrap();
        wal_storage.push((record_id, k.clone(), sealed_val.clone()));
        b2.add(Op::Put, &k, &sealed_val).unwrap();
    }
    let run2 = b2.finish_sealed(scope, &ring).unwrap();

    // Verify encrypted runs leak zero plaintext keys or values on disk.
    assert!(!contains_subslice(&run1.bytes, b"user/0000"));
    assert!(!contains_subslice(&run1.bytes, b"user-payload-0000"));
    assert!(!contains_subslice(&run2.bytes, b"order/0000"));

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

        // Verify point binary search locates the exact same entry.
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
            assert_eq!(
                opened_val.unwrap(),
                format!("user-payload-{idx:04}").as_bytes()
            );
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
            assert_eq!(
                opened_val.unwrap(),
                format!("order-payload-{idx:04}").as_bytes()
            );
        }
    }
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
