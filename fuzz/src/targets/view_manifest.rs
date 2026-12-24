//! `fuzz_view_manifest`: manifest files of [`zr_store::dview`].
//!
//! The first byte selects one of four modes:
//!
//! 0. Raw or checksum-repaired manifest bytes decoded with
//!    [`ManifestHeader::decode`], [`ManifestIdentity::decode`],
//!    [`Manifest::decode`], and [`read_manifest_header`]. Every accepted
//!    manifest must re-encode to the exact same bytes and fail when shortened
//!    by one byte.
//! 1. A valid manifest built at the small settings across multiple levels,
//!    verified for exact round-trip, mutated, and decoded again. Non-forging
//!    mutations must be rejected; any CRC-repaired mutation that remains valid
//!    must re-encode identically.
//! 2. A [`DiskViewStore`] opened at the small settings on a simulated disk,
//!    committed until its manifest advances past generation 1, its manifest
//!    mutated (flipped, truncated, extended, zeroed, overwritten, removed,
//!    zero-generation name added, stray `MANIFEST.tmp` left, or a fuzzed
//!    higher-generation manifest added), reopened, looked up, scanned, and
//!    checked offline. Damage must yield [`StoreError::Corrupt`] carrying the
//!    durable damage mark's text across reopens (or [`StoreError::Invalid`]
//!    only on a forged identity/parameter/format-version mismatch), never a panic, hang, or
//!    wrong value.
//! 3. Arbitrary or checksum-repaired bytes placed directly as `MANIFEST-1` (and
//!    optionally `MANIFEST-2`) in a fresh view directory, then opened through
//!    [`DiskViewStore::open_runs_with_clock`], queried, scanned, and checked.

use std::collections::BTreeMap;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Dir, SimClock, SimDisk};
use zr_store::dview::manifest::{
    MANIFEST_HEADER_BYTES, MANIFEST_HEADER_SEALED_BYTES, MANIFEST_MAGIC, MANIFEST_TMP,
    MANIFEST_VERSION, MANIFEST_ZERO, MAX_IDENTITY_BYTES, Manifest, ManifestHeader,
    ManifestIdentity, ManifestRun, journal_secret_bytes, manifest_file_name, parse_manifest_name,
    read_manifest_header, run_header_crc,
};
use zr_store::dview::run::{RunHeader, RunMeta};
use zr_store::dview::{DEFAULT_PACE, DiskViewConfig, DiskViewStore};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

const UNIT: usize = 4096;
const MAX_INPUT_BYTES: usize = 128 * 1024;
const MAX_MANIFEST_FUZZ_BYTES: usize = 68 * 1024;
const FILTER_KEY: [u8; 16] = *b"fuzz-manifest-k!";
const JOURNAL_SECRET: u64 = 0x4d41_4e49_4645_5354;
const WALL_BASE: u64 = 1_700_000_000_000_000_000;

/// Allocation count bound relative to input and on-disk bytes.
const MANIFEST_ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 8,
};

fn cut(bytes: &[u8], most: usize) -> &[u8] {
    &bytes[..bytes.len().min(most)]
}

fn small_store_config() -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: "fuzz_manifest".into(),
        app_version: "1".into(),
        cluster: 0,
        reads_only_through_step: true,
        journal_secret: JOURNAL_SECRET,
        max_key_bytes: 64,
        max_value_bytes: 512,
        max_batch_bytes: 4096,
        journal_segment_bytes: 6 * UNIT as u64,
        scan_page_bytes: 64,
        table_bytes: 1024,
        block_bytes: UNIT,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: FILTER_KEY,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: DEFAULT_PACE,
        step_bytes: UNIT,
        step_cap_bytes: 24 << 10,
        cache_bytes: 16 << 10,
        open_files: 4,
        ..DiskViewConfig::default()
    }
}

fn remove_all_manifests(dir: &dyn Dir) {
    let names: Vec<String> = dir
        .list()
        .expect("list")
        .into_iter()
        .filter(|n| parse_manifest_name(n).is_some())
        .collect();
    for name in names {
        dir.remove(&name).expect("remove manifest");
    }
    dir.sync().expect("sync dir");
}

fn write_synced(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    if dir.exists(name).unwrap_or(false) {
        dir.remove(name).expect("existing file removes");
    }
    let mut file = dir.create(name).expect("file creates");
    if !bytes.is_empty() {
        file.write_at(0, bytes).expect("file writes");
    }
    file.sync().expect("file syncs");
    dir.sync().expect("dir syncs");
}

/// Repairs manifest magic/version, `body_crc` (when the declared body lies
/// within `raw`), and `header_crc` so the fuzzer exercises body validation.
fn repair_manifest_crcs(raw: &mut [u8], stamp_magic: bool) {
    if raw.len() < MANIFEST_HEADER_BYTES {
        return;
    }
    if stamp_magic {
        raw[0..4].copy_from_slice(&MANIFEST_MAGIC);
        raw[4..8].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
    }
    let body_len = u32::from_le_bytes([raw[96], raw[97], raw[98], raw[99]]) as usize;
    if let Some(used) = MANIFEST_HEADER_BYTES.checked_add(body_len)
        && used <= raw.len()
    {
        let body_crc = crc32c(&raw[MANIFEST_HEADER_BYTES..used]);
        raw[100..104].copy_from_slice(&body_crc.to_le_bytes());
    }
    let header_crc = crc32c(&raw[..MANIFEST_HEADER_SEALED_BYTES]);
    raw[MANIFEST_HEADER_SEALED_BYTES..MANIFEST_HEADER_BYTES]
        .copy_from_slice(&header_crc.to_le_bytes());
}

/// Applies one mutation to `bytes`, returning `(changed, may_forge_crc)`.
fn mutate_manifest_bytes(bytes: &mut Vec<u8>, input: &mut Input<'_>) -> (bool, bool) {
    let kind = input.byte() % 6;
    let len = bytes.len();
    match kind {
        // Single-byte XOR (CRC-32C detects every single-byte flip with certainty).
        0 if len > 0 => {
            let at = input.below(len);
            let mask = input.byte() | 1;
            bytes[at] ^= mask;
            (true, false)
        }
        // Truncate strictly shorter.
        1 if len > 0 => {
            let new_len = input.below(len);
            bytes.truncate(new_len);
            (true, false)
        }
        // Extend with at least one byte.
        2 => {
            let extra = 1 + input.below(64);
            let fill = input.byte();
            let target = len.saturating_add(extra).min(MAX_MANIFEST_FUZZ_BYTES);
            if target > len {
                bytes.resize(target, fill);
                (true, false)
            } else {
                (false, false)
            }
        }
        // Zero-fill a range of bytes.
        3 if len > 0 => {
            let at = input.below(len);
            let end = (at + 1 + input.below(512)).min(len);
            let mut changed = false;
            for b in &mut bytes[at..end] {
                if *b != 0 {
                    *b = 0;
                    changed = true;
                }
            }
            (changed, changed && (end - at) > 4)
        }
        // Overwrite with bytes from input, optionally recomputing CRCs.
        4 => {
            let patch = cut(input.piece(), 256);
            if patch.is_empty() {
                return (false, false);
            }
            let at = input.below(len + 1);
            let end = at.saturating_add(patch.len()).min(MAX_MANIFEST_FUZZ_BYTES);
            if end <= at {
                return (false, false);
            }
            if end > bytes.len() {
                bytes.resize(end, 0);
            }
            let slice = &patch[..end - at];
            let changed = &bytes[at..end] != slice;
            bytes[at..end].copy_from_slice(slice);
            if input.bool() {
                repair_manifest_crcs(bytes, false);
            }
            (changed, true)
        }
        // Flip one byte and repair CRCs to probe structural validators.
        _ if len > 0 => {
            let at = input.below(len);
            bytes[at] ^= input.byte() | 1;
            repair_manifest_crcs(bytes, false);
            (true, true)
        }
        _ => (false, false),
    }
}

fn check_round_trip(raw: &[u8], expected_gen: Option<u64>) {
    if let Ok(mut decoded) = Manifest::decode(raw, expected_gen) {
        let reencoded = decoded
            .encode()
            .expect("a decoded manifest must re-encode cleanly");
        assert_eq!(reencoded, raw, "manifest decode/encode round-trip mismatch");
        let reparsed = Manifest::decode(&reencoded, Some(decoded.header.generation))
            .expect("re-encoded manifest must decode");
        assert_eq!(reparsed, decoded, "re-parsed manifest differs");
        assert!(
            Manifest::decode(&raw[..raw.len() - 1], expected_gen).is_err(),
            "manifest shortened by one byte must not decode"
        );
    }
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let bounded = cut(data, MAX_INPUT_BYTES);
    let mut input = Input::new(bounded);
    match input.byte() % 4 {
        0 => raw_manifest_bytes(&mut input, bounded.len()),
        1 => built_and_damaged_manifest(&mut input, bounded.len()),
        2 => store_manifest_damage(&mut input, bounded.len()),
        _ => raw_manifest_in_store(&mut input, bounded.len()),
    }
}

/// Mode 0: decode raw or CRC-repaired manifest bytes and check exact round-trip.
fn raw_manifest_bytes(input: &mut Input<'_>, given: usize) {
    let flags = input.byte();
    let gen_num = u64::from(input.byte() % 4) + 1;
    let expected_gen = (flags & 8 != 0).then_some(gen_num);
    let mut raw = cut(input.rest(), MAX_MANIFEST_FUZZ_BYTES).to_vec();
    if flags & 2 != 0 && !raw.is_empty() && !raw.len().is_multiple_of(UNIT) {
        let padded = raw
            .len()
            .next_multiple_of(UNIT)
            .min(MAX_MANIFEST_FUZZ_BYTES);
        raw.resize(padded, 0);
    }
    if flags & 1 != 0 {
        repair_manifest_crcs(&mut raw, flags & 4 != 0);
    }

    let disk = SimDisk::new(u64::from(flags), SimClock::new(WALL_BASE));
    let dir = disk.dir("m");
    write_synced(&*dir, &manifest_file_name(gen_num), &raw);

    let units = (given + raw.len()) as u64;
    let (_, allocs) = counted(|| {
        let _ = ManifestHeader::decode(&raw, expected_gen);
        let _ = ManifestIdentity::decode(&raw[..raw.len().min(MAX_IDENTITY_BYTES + 16)]);
        check_round_trip(&raw, expected_gen);
        if let Err(e) = read_manifest_header(&*dir, gen_num) {
            assert!(
                matches!(e, StoreError::Corrupt(_))
                    || matches!(
                        e,
                        StoreError::Invalid(ref msg) if msg.contains("has format version")
                    ),
                "read_manifest_header returned unexpected error on sound disk: {e:?}"
            );
        }
    });
    MANIFEST_ALLOCATIONS.check("view manifest raw allocations", allocs, units);
}

fn ascii_token(bytes: &[u8], max_len: usize) -> String {
    bytes
        .iter()
        .take(max_len)
        .map(|&b| (b'a' + (b % 26)) as char)
        .collect()
}

/// Mode 1: build a valid multi-level manifest, mutate it, and decode.
fn built_and_damaged_manifest(input: &mut Input<'_>, given: usize) {
    let generation = u64::from(input.byte() % 8) + 1;
    let position = Lsn(u64::from(input.u16()).max(1));
    let journal_epoch = u64::from(input.byte() % 4) + 1;
    let journal_seq = u64::from(input.u16());
    let name = ascii_token(input.piece(), 32);
    let app_version = ascii_token(input.piece(), 16);
    let declared = input.byte() & 1;

    let identity = ManifestIdentity {
        partition: u32::from(input.byte() % 4),
        name,
        app_version,
        cluster: u64::from(input.byte() % 4),
        declared,
    };
    let mut manifest = Manifest::initial(
        UNIT as u32,
        UNIT as u32,
        FILTER_KEY,
        journal_secret_bytes(JOURNAL_SECRET),
        identity,
    );
    manifest.header.generation = generation;
    manifest.header.position = position;
    manifest.header.journal_epoch = journal_epoch;
    manifest.header.journal_seq = journal_seq;

    let run_count = input.below(7);
    let mut next_run = 1u64;
    let mut next_key_by_level = [0u16; 4];
    for _ in 0..run_count {
        let level = input.byte() % 4;
        let run = next_run;
        next_run += 1 + u64::from(input.byte() % 3);
        let units = 4 + u32::from(input.byte() % 8);
        let top_units = 1u16;
        let top_unit = units - u32::from(top_units);
        let last_lsn = Lsn((u64::from(input.u16()) % position.0) + 1);
        let first_lsn = Lsn((u64::from(input.u16()) % last_lsn.0) + 1);
        let single = input.bool();
        let (first_key, last_key) = if level == 0 {
            let a = input.byte();
            let b = if single { a } else { a.saturating_add(1) };
            let fk = format!("l0-{a:03}").into_bytes();
            let lk = if single {
                fk.clone()
            } else if b == a {
                format!("l0-{a:03}z").into_bytes()
            } else {
                format!("l0-{b:03}").into_bytes()
            };
            (fk, lk)
        } else {
            let slot = &mut next_key_by_level[usize::from(level)];
            let start = *slot;
            let end = if single { start } else { start + 1 };
            *slot = end + 1;
            (
                format!("k-{start:05}").into_bytes(),
                format!("k-{end:05}").into_bytes(),
            )
        };
        let entries = if first_key == last_key {
            1u64
        } else {
            2 + u64::from(input.byte() % 20)
        };
        let deletes = u64::from(input.byte()) % (entries + 1);
        let mut header = RunHeader {
            run,
            entries,
            deletes,
            units,
            top_unit,
            top_units,
            first_lsn,
            last_lsn,
            first_key_len: first_key.len() as u16,
            last_key_len: last_key.len() as u16,
            crc: 0,
        };
        header.crc = run_header_crc(&header);
        manifest.runs.push(ManifestRun {
            level,
            meta: RunMeta {
                header,
                first_key,
                last_key,
            },
        });
    }
    manifest.header.next_run = next_run;
    manifest.canonical_sort_runs();

    let original = manifest.encode().expect("built manifest encodes");
    let mut raw = original.clone();
    let mutations = input.below(4);
    let mut applied = 0usize;
    let mut forged = false;
    for _ in 0..mutations {
        let (c, f) = mutate_manifest_bytes(&mut raw, input);
        if c {
            applied += 1;
        }
        forged |= f;
    }
    let changed = raw != original;
    if applied > 1 {
        forged = true;
    }

    let units = (given + raw.len()) as u64;
    let (_, allocs) = counted(|| match Manifest::decode(&raw, Some(generation)) {
        Ok(mut decoded) => {
            assert!(
                !changed || forged,
                "non-forging manifest mutation decoded cleanly"
            );
            let reencoded = decoded.encode().expect("decoded manifest re-encodes");
            assert_eq!(reencoded, raw, "manifest round-trip mismatch");
            if !changed {
                assert_eq!(decoded, manifest, "undamaged manifest decoded differently");
            }
        }
        Err(_) => assert!(changed, "undamaged built manifest failed to decode"),
    });
    MANIFEST_ALLOCATIONS.check("view manifest built allocations", allocs, units);
}

/// Mode 2: damage a [`DiskViewStore`]'s manifest files on a simulated disk and
/// verify open, lookup, scan, and offline check behavior.
fn store_manifest_damage(input: &mut Input<'_>, given: usize) {
    let clock = SimClock::new(WALL_BASE);
    let disk = SimDisk::new(u64::from(input.byte()), clock.clone());
    let dir = disk.dir("view");
    let cfg = small_store_config();
    let clock_arc: Arc<dyn zr_io::Clock> = Arc::new(clock.clone());

    let mut store =
        DiskViewStore::open_runs_with_clock(Arc::clone(&dir), cfg.clone(), Arc::clone(&clock_arc))
            .expect("fresh disk view opens");
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let batches = 2 + input.below(5);
    let mut cp = 0u64;
    for b in 0..batches {
        let mut batch = ViewBatch::new();
        let ops = 1 + input.below(4);
        for o in 0..ops {
            let key = format!("m{:02}_{:02}", (b * 2 + o) % 10, input.byte() % 4).into_bytes();
            if input.byte().is_multiple_of(4) && model.contains_key(&key) {
                batch.delete(key.clone());
                model.remove(&key);
            } else {
                let val = vec![input.byte(); 8 + input.below(40)];
                batch.put(key.clone(), val.clone());
                model.insert(key, val);
            }
        }
        if model.is_empty() {
            batch.put(b"anchor".to_vec(), b"ok".to_vec());
            model.insert(b"anchor".to_vec(), b"ok".to_vec());
        }
        cp += 1;
        store.commit(&batch, Lsn(cp)).expect("batch commits");
    }
    for _ in 0..32 {
        if store.step().expect("step succeeds") == 0 {
            break;
        }
    }
    drop(store);

    let highest = dir
        .list()
        .expect("list")
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .expect("at least one manifest");
    let manifest_name = manifest_file_name(highest);
    let mut damaged = false;
    let mut forged = false;
    match input.byte() % 6 {
        // Leave intact (optionally leave stray MANIFEST.tmp to confirm sweep).
        0 => {
            if input.bool() {
                write_synced(&*dir, MANIFEST_TMP, cut(input.piece(), 512));
            }
        }
        // Mutate highest manifest in place.
        1 | 2 => {
            let mut raw = disk.read_file("view", &manifest_name).expect("manifest");
            let (c, f) = mutate_manifest_bytes(&mut raw, input);
            damaged = c;
            forged = f;
            if c {
                write_synced(&*dir, &manifest_name, &raw);
            }
        }
        // Remove all finalized manifests (runs/journal remain without manifest -> damage).
        3 => {
            remove_all_manifests(&*dir);
            damaged = true;
        }
        // Place forbidden zero-generation manifest name: alone it is damage;
        // alongside a valid higher manifest it is swept on open.
        4 => {
            if input.bool() {
                remove_all_manifests(&*dir);
                damaged = true;
            }
            write_synced(&*dir, MANIFEST_ZERO, cut(input.piece(), UNIT));
        }
        // Place a fuzzed higher-generation manifest.
        _ => {
            let next_name = manifest_file_name(highest.saturating_add(1));
            let mut raw = cut(input.piece(), 8192).to_vec();
            if input.bool() {
                repair_manifest_crcs(&mut raw, input.bool());
            }
            write_synced(&*dir, &next_name, &raw);
            damaged = true;
            forged = true;
        }
    }

    let probe = cut(input.piece(), 32);
    let stored_bytes: usize = dir
        .list()
        .unwrap_or_default()
        .iter()
        .filter_map(|n| disk.read_file("view", n))
        .map(|b| b.len())
        .sum();
    let units = (given + stored_bytes) as u64;
    let (_, allocs) = counted(|| {
        let store = match DiskViewStore::open_runs_with_clock(
            Arc::clone(&dir),
            cfg.clone(),
            Arc::clone(&clock_arc),
        ) {
            Ok(s) => s,
            Err(StoreError::Corrupt(_)) => {
                assert!(damaged, "undamaged manifest failed open with Corrupt");
                return;
            }
            Err(StoreError::Invalid(_)) => {
                assert!(
                    forged,
                    "non-forged manifest mutation returned Invalid instead of Corrupt/mark"
                );
                return;
            }
            Err(other) => panic!("unexpected open error after manifest mutation: {other:?}"),
        };

        if let Some(mark) = store.damage() {
            assert!(damaged, "undamaged store opened marked: {mark}");
            let get_err = store.get(b"anchor").expect_err("marked store refuses get");
            assert!(
                matches!(get_err, StoreError::Corrupt(ref m) if m == &mark),
                "get error disagrees with mark: {get_err:?}"
            );
            let scan_err = store
                .scan(b"", &mut |_, _| true)
                .expect_err("marked store refuses scan");
            assert!(
                matches!(scan_err, StoreError::Corrupt(ref m) if m == &mark),
                "scan error disagrees with mark: {scan_err:?}"
            );
            drop(store);
            let disk_mark = DiskViewStore::damage_at(&*dir, &cfg)
                .expect("damage_at")
                .expect("DAMAGE file written");
            assert_eq!(disk_mark, mark, "persisted DAMAGE disagrees with mark");
            let reopened = DiskViewStore::open_runs_with_clock(
                Arc::clone(&dir),
                cfg.clone(),
                Arc::clone(&clock_arc),
            )
            .expect("marked store reopens refusing");
            assert_eq!(reopened.damage().as_deref(), Some(mark.as_str()));
            return;
        }

        assert!(
            !damaged || forged,
            "non-forging manifest damage opened unmarked"
        );
        let mut got = BTreeMap::new();
        match store.scan(b"", &mut |k, v| {
            got.insert(k.to_vec(), v.to_vec());
            true
        }) {
            Ok(()) if !forged => {
                assert_eq!(store.checkpoint(), Lsn(cp));
                assert_eq!(got, model, "scanned entries disagree with model");
            }
            Ok(()) => {}
            Err(StoreError::Corrupt(msg)) => {
                let mark = store.damage().expect("Corrupt sets damage mark");
                assert_eq!(msg, mark);
            }
            Err(other) => panic!("unexpected scan error: {other:?}"),
        }
        match store.get(probe) {
            Ok(val) if !forged => assert_eq!(val.as_ref(), model.get(probe)),
            Ok(_) | Err(StoreError::Corrupt(_)) => {}
            Err(other) => panic!("unexpected get error: {other:?}"),
        }
        drop(store);
        let _ = DiskViewStore::check_dir_with_clock(&*dir, &clock);
    });
    MANIFEST_ALLOCATIONS.check("view manifest store allocations", allocs, units);
}

/// Mode 3: write raw manifest bytes directly into an otherwise empty directory
/// and exercise `DiskViewStore::open_runs_with_clock`, `get`, `scan`, and
/// `check_dir_with_clock`.
fn raw_manifest_in_store(input: &mut Input<'_>, given: usize) {
    let flags = input.byte();
    let probe = cut(input.piece(), 32);
    let mut raw1 = cut(input.rest(), MAX_MANIFEST_FUZZ_BYTES).to_vec();
    if flags & 2 != 0 && !raw1.is_empty() && !raw1.len().is_multiple_of(UNIT) {
        let padded = raw1
            .len()
            .next_multiple_of(UNIT)
            .min(MAX_MANIFEST_FUZZ_BYTES);
        raw1.resize(padded, 0);
    }
    if flags & 1 != 0 {
        repair_manifest_crcs(&mut raw1, flags & 4 != 0);
    }

    let clock = SimClock::new(WALL_BASE);
    let disk = SimDisk::new(u64::from(flags), clock.clone());
    let dir = disk.dir("raw_view");
    let cfg = small_store_config();
    let clock_arc: Arc<dyn zr_io::Clock> = Arc::new(clock.clone());
    write_synced(&*dir, &manifest_file_name(1), &raw1);
    if flags & 8 != 0 {
        write_synced(&*dir, &manifest_file_name(2), &raw1);
    }

    let units = (given + raw1.len() * if flags & 8 != 0 { 2 } else { 1 }) as u64;
    let (_, allocs) = counted(|| {
        match DiskViewStore::open_runs_with_clock(
            Arc::clone(&dir),
            cfg.clone(),
            Arc::clone(&clock_arc),
        ) {
            Ok(store) => {
                let first_mark = store.damage();
                for res in [
                    store.get(probe).map(|_| ()),
                    store.scan(b"", &mut |_, _| true),
                ] {
                    match res {
                        Ok(()) => {}
                        Err(StoreError::Corrupt(msg)) => {
                            let mark = store.damage().expect("Corrupt carries mark");
                            assert_eq!(msg, mark);
                            if let Some(ref fm) = first_mark {
                                assert_eq!(&mark, fm);
                            }
                        }
                        Err(other) => panic!("unexpected read error on raw manifest: {other:?}"),
                    }
                }
                let final_mark = store.damage();
                drop(store);
                if let Some(mark) = final_mark {
                    let reopened = DiskViewStore::open_runs_with_clock(
                        Arc::clone(&dir),
                        cfg.clone(),
                        Arc::clone(&clock_arc),
                    )
                    .expect("marked store reopens refusing");
                    assert_eq!(reopened.damage().as_deref(), Some(mark.as_str()));
                }
            }
            Err(StoreError::Corrupt(_) | StoreError::Invalid(_)) => {}
            Err(other) => panic!("unexpected open error on raw manifest: {other:?}"),
        }
        let _ = DiskViewStore::check_dir_with_clock(&*dir, &clock);
    });
    MANIFEST_ALLOCATIONS.check("view manifest raw store allocations", allocs, units);
}

fn sample_empty_manifest() -> Vec<u8> {
    let id = ManifestIdentity {
        partition: 0,
        name: "fuzz_manifest".into(),
        app_version: "1".into(),
        cluster: 0,
        declared: 1,
    };
    let mut m = Manifest::initial(
        UNIT as u32,
        UNIT as u32,
        FILTER_KEY,
        journal_secret_bytes(JOURNAL_SECRET),
        id,
    );
    m.encode().expect("empty manifest encodes")
}

fn sample_store_manifest() -> Vec<u8> {
    let clock = SimClock::new(WALL_BASE);
    let disk = SimDisk::new(9, clock.clone());
    let dir = disk.dir("seed");
    let cfg = small_store_config();
    let mut store =
        DiskViewStore::open_runs_with_clock(Arc::clone(&dir), cfg, Arc::new(clock)).expect("open");
    for i in 1..=8u64 {
        let mut batch = ViewBatch::new();
        for j in 0..4u64 {
            let k = format!("k-{:02}-{:02}", (i * 3 + j) % 11, j).into_bytes();
            batch.put(k, vec![i as u8; 40]);
        }
        store.commit(&batch, Lsn(i)).expect("commit");
    }
    for _ in 0..32 {
        if store.step().expect("step") == 0 {
            break;
        }
    }
    drop(store);
    let highest = dir
        .list()
        .expect("list")
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .expect("manifest");
    disk.read_file("seed", &manifest_file_name(highest))
        .expect("manifest bytes")
}

/// Seed corpus constructed at the small settings with empty and multi-level
/// manifests, header/body damage cases, and full-store manifest mutations.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let empty = sample_empty_manifest();
    let populated = sample_store_manifest();

    let mut bad_hdr_crc = populated.clone();
    bad_hdr_crc[10] ^= 0x01;
    let mut bad_body_crc = populated.clone();
    bad_body_crc[MANIFEST_HEADER_BYTES + 1] ^= 0x80;
    let mut bad_padding = empty.clone();
    bad_padding[UNIT - 1] = 0xff;

    for raw in [
        empty.clone(),
        populated.clone(),
        Vec::new(),
        b"ZRVM".to_vec(),
        empty[..MANIFEST_HEADER_BYTES - 1].to_vec(),
        empty[..UNIT - 1].to_vec(),
        bad_hdr_crc.clone(),
        bad_body_crc,
        bad_padding,
    ] {
        out.push(Script::new().byte(0).byte(0).byte(0).raw(&raw).build());
    }
    // Checksum-repaired raw mode (mode 0).
    out.push(
        Script::new()
            .byte(0)
            .byte(1 | 2 | 4 | 8)
            .byte(0)
            .raw(&bad_hdr_crc[..MANIFEST_HEADER_BYTES + 24])
            .build(),
    );

    // Mode 1: built multi-level manifests with and without mutations.
    for (run_count, mut_count, mut_kind) in [
        (0u8, 0u8, 0u8),
        (3, 0, 0),
        (4, 1, 0),
        (2, 1, 1),
        (2, 1, 2),
        (3, 1, 5),
    ] {
        let mut s = Script::new();
        s.byte(1)
            .byte(2)
            .u16(50)
            .byte(1)
            .u16(12)
            .piece(b"accounts")
            .piece(b"v1")
            .byte(1)
            .byte(0)
            .byte(0)
            .byte(run_count);
        for r in 0..run_count {
            s.byte(r % 3)
                .byte(0)
                .byte(1)
                .u16(40)
                .u16(10)
                .byte(r & 1)
                .byte(r * 10)
                .byte(3)
                .byte(1);
        }
        s.byte(mut_count)
            .byte(mut_kind)
            .u16(16)
            .byte(0x04)
            .piece(b"mut")
            .byte(1);
        out.push(s.build());
    }

    // Mode 2: full store with stray MANIFEST.tmp, bit flip, truncate, remove,
    // MANIFEST-0 (both swept alongside valid manifest and alone as damage), and
    // bogus higher generation.
    for (action, arg) in [(0u8, 1u8), (1, 0), (2, 1), (3, 0), (4, 0), (4, 1), (5, 0)] {
        let mut s = Script::new();
        s.byte(2).byte(3).byte(2);
        for b in 0..4u8 {
            s.byte(0)
                .byte(b)
                .byte(1)
                .byte(0x11_u8.wrapping_mul(b + 1))
                .byte(12);
        }
        s.byte(action);
        match action {
            0 => {
                s.byte(arg).piece(b"partial");
            }
            4 => {
                s.byte(arg).piece(b"zero-manifest");
            }
            5 => {
                s.piece(b"ZRVMbad").byte(1).byte(1);
            }
            _ => {
                s.byte(arg).u16(12).byte(0x01);
            }
        }
        s.piece(b"anchor");
        out.push(s.build());
    }

    // Mode 3: raw manifest bytes placed directly in a store directory.
    for (flags, raw) in [
        (0u8, empty),
        (0, bad_hdr_crc),
        (8, populated),
        (1 | 2 | 4, b"ZRVMshort".to_vec()),
    ] {
        out.push(
            Script::new()
                .byte(3)
                .byte(flags)
                .piece(b"anchor")
                .raw(&raw)
                .build(),
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 65_536,
                "seed {i} is {} bytes, above target max_len 65536",
                seed.len()
            );
            run(seed);
        }
    }

    #[test]
    fn empty_and_oversized_inputs_do_not_panic() {
        run(&[]);
        run(&[0]);
        run(&[3, 0]);
        run(&vec![0xa5; MAX_INPUT_BYTES + 1024]);
    }

    #[test]
    fn raw_manifest_header_accepts_valid_crc_unsupported_version_refusal() {
        // crash-67af7b3cf2c8c14c686d74fbd604450442ce596a (base64: ADsAWlJWTQ==):
        // mode 0 with unit-padding and CRC repair (without stamping version 1)
        // produces a valid-CRC version-0 header that read_manifest_header
        // refuses with StoreError::Invalid per D-041-P2-2.
        run(&[0, 59, 0, 90, 82, 86, 77]);
    }
}
