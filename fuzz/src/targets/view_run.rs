//! `fuzz_view_run`: sorted run files and block decoders of [`zr_store::dview`].
//!
//! The first byte selects one of four modes:
//!
//! 0. Raw or checksum-repaired run bytes placed on a simulated disk: opened via
//!    [`RunReader::open`], queried with point lookups, full and bounded range
//!    scans, and checked with [`RunReader::check_counted`]. A damaged run must
//!    return [`RunError::Corrupt`], never another error, panic, hang, or
//!    unsorted entry. Any run that passes `check_counted` must match its full
//!    iteration and sampled point lookups.
//! 1. Individual unit-aligned block bytes decoded directly through
//!    [`DataBlock::decode`], [`FilterBlock::decode`], [`IndexBlock::decode`],
//!    and [`TopIndexBlock::decode`], with optional header checksum repair.
//! 2. A valid sorted run written at the small settings with [`RunWriter`],
//!    verified against its model, mutated, and reopened via
//!    [`RunReader::open_expected`] and [`RunReader::open`]. Non-forging
//!    mutations must fail `check` with [`RunError::Corrupt`] and never yield a
//!    wrong entry.
//! 3. A [`DiskViewStore`] opened at the small settings on a simulated disk,
//!    committed until at least one `.run` file is flushed, its run file
//!    mutated, reopened, looked up, scanned (directly and through a reader),
//!    and checked offline. Any corruption must yield [`StoreError::Corrupt`]
//!    carrying the durable damage mark's exact text across reopens, and never
//!    a wrong value.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Dir, SimClock, SimDisk};
use zr_store::dview::block::{
    BLOCK_HEADER_BYTES, BLOCK_MAGIC, BlockHeader, BlockKind, DataBlock, DataBlockBuilder,
    FilterBlock, IndexBlock, IndexBlockBuilder, TopEntry, TopIndexBlock,
};
use zr_store::dview::filter::BloomFilter;
use zr_store::dview::manifest::{Manifest, parse_manifest_name};
use zr_store::dview::run::{
    RUN_HEADER_BYTES, RUN_HEADER_SEALED_BYTES, RUN_MAGIC, RUN_VERSION, RunConfig, RunError,
    RunHeader, RunReader, RunWriter, run_file_name,
};
use zr_store::dview::{DEFAULT_PACE, DiskViewConfig, DiskViewStore};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

const UNIT: usize = 4096;
const MAX_INPUT_BYTES: usize = 128 * 1024;
const MAX_RUN_BYTES: usize = 68 * 1024;
const MAX_BLOCK_FUZZ_BYTES: usize = 16 * 1024;
const MAX_SCAN_ENTRIES: usize = 16_384;
const MAX_SAMPLE_LOOKUPS: usize = 64;
const FILTER_KEY: [u8; 16] = *b"fuzz-view-run-k!";
const WALL_BASE: u64 = 1_700_000_000_000_000_000;

/// Allocation count bound relative to input and on-disk bytes.
const RUN_ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 8,
};

fn cut(bytes: &[u8], most: usize) -> &[u8] {
    &bytes[..bytes.len().min(most)]
}

fn small_run_config(filter_bits: u32) -> RunConfig {
    RunConfig {
        unit_bytes: UNIT,
        block_bytes: UNIT,
        run_bytes: 16 << 10,
        filter_bits,
        filter_key: FILTER_KEY,
        write_buffer_bytes: UNIT,
    }
}

fn small_store_config(filter_bits: u32) -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: "fuzz_run".into(),
        app_version: "1".into(),
        cluster: 0,
        reads_only_through_step: true,
        journal_secret: 0x5255_4e5f_4655_5a5a,
        max_key_bytes: 64,
        max_value_bytes: 512,
        max_batch_bytes: 4096,
        journal_segment_bytes: 6 * UNIT as u64,
        scan_page_bytes: 64,
        table_bytes: 1024,
        block_bytes: UNIT,
        run_bytes: 16 << 10,
        filter_bits,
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

fn make_bound(kind: u8, key: &[u8]) -> Bound<&[u8]> {
    match kind % 3 {
        0 => Bound::Unbounded,
        1 => Bound::Included(key),
        _ => Bound::Excluded(key),
    }
}

fn in_bounds(key: &[u8], from: Bound<&[u8]>, to: Bound<&[u8]>) -> bool {
    let lo = match from {
        Bound::Unbounded => true,
        Bound::Included(k) => key >= k,
        Bound::Excluded(k) => key > k,
    };
    let hi = match to {
        Bound::Unbounded => true,
        Bound::Included(k) => key <= k,
        Bound::Excluded(k) => key < k,
    };
    lo && hi
}

fn assert_corrupt_run(err: &RunError, what: &str) {
    assert!(
        matches!(err, RunError::Corrupt(_)),
        "{what}: expected RunError::Corrupt on sound simulated disk, got {err:?}"
    );
}

/// Repairs unit-0 run header magic/version/CRC when requested so the fuzzer
/// reaches deeper structural invariants.
fn repair_run_header(raw: &mut [u8], run_id: u64, stamp_magic: bool) {
    if raw.len() < RUN_HEADER_BYTES {
        return;
    }
    if stamp_magic {
        raw[0..4].copy_from_slice(&RUN_MAGIC);
        raw[4..8].copy_from_slice(&RUN_VERSION.to_le_bytes());
        raw[8..16].copy_from_slice(&run_id.to_le_bytes());
    }
    let crc = crc32c(&raw[..RUN_HEADER_SEALED_BYTES]);
    raw[RUN_HEADER_SEALED_BYTES..RUN_HEADER_BYTES].copy_from_slice(&crc.to_le_bytes());
}

/// Repairs CRC-32C headers on unit-aligned blocks starting with `BLOCK_MAGIC`.
fn repair_block_crcs(raw: &mut [u8]) {
    let mut offset = UNIT;
    while offset + BLOCK_HEADER_BYTES <= raw.len() {
        if raw[offset..offset + 4] == BLOCK_MAGIC {
            let used = u32::from_le_bytes([
                raw[offset + 8],
                raw[offset + 9],
                raw[offset + 10],
                raw[offset + 11],
            ]) as usize;
            let remaining = raw.len() - offset;
            if (BLOCK_HEADER_BYTES..=remaining).contains(&used) {
                let crc = BlockHeader::compute_crc(&raw[offset..], used);
                raw[offset + 28..offset + 32].copy_from_slice(&crc.to_le_bytes());
                let step = used.div_ceil(UNIT).saturating_mul(UNIT).max(UNIT);
                offset = offset.saturating_add(step);
                continue;
            }
        }
        offset = offset.saturating_add(UNIT);
    }
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let bounded = cut(data, MAX_INPUT_BYTES);
    let mut input = Input::new(bounded);
    match input.byte() % 4 {
        0 => raw_run_bytes(&mut input, bounded.len()),
        1 => raw_block_bytes(&mut input, bounded.len()),
        2 => built_and_damaged_run(&mut input, bounded.len()),
        _ => store_run_damage(&mut input, bounded.len()),
    }
}

/// Mode 0: open, look up, scan, and check raw or CRC-repaired run bytes.
fn raw_run_bytes(input: &mut Input<'_>, given: usize) {
    let flags = input.byte();
    let run_id = u64::from(input.byte() % 4) + 1;
    let from_kind = input.byte();
    let to_kind = input.byte();
    let probe = cut(input.piece(), 64);
    let from_key = cut(input.piece(), 32);
    let to_key = cut(input.piece(), 32);

    let mut raw = cut(input.rest(), MAX_RUN_BYTES).to_vec();
    if flags & 2 != 0 && !raw.is_empty() && !raw.len().is_multiple_of(UNIT) {
        let padded = raw.len().next_multiple_of(UNIT).min(MAX_RUN_BYTES);
        raw.resize(padded, 0);
    }
    if flags & 1 != 0 {
        repair_run_header(&mut raw, run_id, flags & 8 != 0);
    }
    if flags & 4 != 0 {
        repair_block_crcs(&mut raw);
    }

    let disk = SimDisk::new(u64::from(flags), SimClock::new(WALL_BASE));
    let dir = disk.dir("run");
    write_synced(&*dir, &run_file_name(run_id), &raw);

    let units = (given + raw.len()) as u64;
    let (_, allocs) = counted(|| {
        let _ = RunHeader::decode(&raw[..raw.len().min(UNIT)], Some(run_id), UNIT);
        let reader = match RunReader::open(&*dir, run_id, UNIT) {
            Ok(reader) => reader,
            Err(e) => {
                assert_corrupt_run(&e, "raw RunReader::open");
                return;
            }
        };
        for key in [probe, reader.first_key(), reader.last_key(), b"".as_slice()] {
            if let Err(e) = reader.get(key, &FILTER_KEY) {
                assert_corrupt_run(&e, "raw RunReader::get");
            }
        }
        let mut iter = reader.iter();
        let mut prev: Option<Vec<u8>> = None;
        for _ in 0..MAX_SCAN_ENTRIES {
            match iter.next_entry() {
                Ok(Some((k, _))) => {
                    if let Some(ref p) = prev {
                        assert!(
                            p.as_slice() < k,
                            "run iterator yielded keys out of strict order"
                        );
                    }
                    let buf = prev.get_or_insert_with(Vec::new);
                    buf.clear();
                    buf.extend_from_slice(k);
                }
                Ok(None) => break,
                Err(e) => {
                    assert_corrupt_run(&e, "raw RunReader::iter");
                    break;
                }
            }
        }
        let from = make_bound(from_kind, from_key);
        let to = make_bound(to_kind, to_key);
        let mut range = reader.range(from, to);
        prev = None;
        for _ in 0..MAX_SCAN_ENTRIES {
            match range.next_entry() {
                Ok(Some((k, _))) => {
                    assert!(
                        in_bounds(k, from, to),
                        "range iterator yielded out-of-bounds key"
                    );
                    if let Some(ref p) = prev {
                        assert!(
                            p.as_slice() < k,
                            "range iterator keys not strictly ascending"
                        );
                    }
                    let buf = prev.get_or_insert_with(Vec::new);
                    buf.clear();
                    buf.extend_from_slice(k);
                }
                Ok(None) => break,
                Err(e) => {
                    assert_corrupt_run(&e, "raw RunReader::range");
                    break;
                }
            }
        }
        match reader.check_counted(&FILTER_KEY) {
            Ok(counts) => {
                assert_eq!(counts.entries_read, reader.header().entries);
                assert_eq!(counts.deletes_read, reader.header().deletes);
                let mut entries = 0u64;
                let mut deletes = 0u64;
                let mut first_seen: Option<Vec<u8>> = None;
                let mut last_seen: Option<Vec<u8>> = None;
                let mut samples: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
                let stride = (counts.entries_read / MAX_SAMPLE_LOOKUPS as u64).max(1);
                let mut full = reader.iter();
                while let Some((k, v)) = full
                    .next_entry()
                    .expect("checked run must iterate without error")
                {
                    if first_seen.is_none() {
                        first_seen = Some(k.to_vec());
                    }
                    if let Some(ref prev_k) = last_seen {
                        assert!(prev_k.as_slice() < k, "checked run keys not sorted");
                    }
                    if entries.is_multiple_of(stride) && samples.len() < MAX_SAMPLE_LOOKUPS {
                        samples.push((k.to_vec(), v.map(<[u8]>::to_vec)));
                    }
                    let buf = last_seen.get_or_insert_with(Vec::new);
                    buf.clear();
                    buf.extend_from_slice(k);
                    entries += 1;
                    if v.is_none() {
                        deletes += 1;
                    }
                }
                assert_eq!(entries, counts.entries_read);
                assert_eq!(deletes, counts.deletes_read);
                assert_eq!(first_seen.as_deref(), Some(reader.first_key()));
                assert_eq!(last_seen.as_deref(), Some(reader.last_key()));
                for (k, v) in samples {
                    let got = reader
                        .get(&k, &FILTER_KEY)
                        .expect("checked run lookup succeeds");
                    assert_eq!(got, Some(v), "checked run get disagrees with iter");
                }
            }
            Err(e) => assert_corrupt_run(&e, "raw RunReader::check_counted"),
        }
    });
    RUN_ALLOCATIONS.check("view run raw allocations", allocs, units);
}

/// Mode 1: decode raw or header-repaired unit-aligned run blocks directly.
fn raw_block_bytes(input: &mut Input<'_>, given: usize) {
    let kind_sel = input.byte() % 4;
    let flags = input.byte();
    let unit = 1 + u32::from(input.byte() % 8);
    let probe = cut(input.piece(), 64);
    let mut raw = cut(input.rest(), MAX_BLOCK_FUZZ_BYTES).to_vec();
    let kind = match kind_sel {
        0 => BlockKind::Data,
        1 => BlockKind::Filter,
        2 => BlockKind::Index,
        _ => BlockKind::Top,
    };
    if flags & 1 != 0 && !raw.is_empty() {
        let used = raw.len().clamp(BLOCK_HEADER_BYTES, MAX_BLOCK_FUZZ_BYTES);
        let padded = used.next_multiple_of(UNIT).min(MAX_BLOCK_FUZZ_BYTES);
        let used = used.min(padded);
        raw.resize(padded, 0);
        raw[0..4].copy_from_slice(&BLOCK_MAGIC);
        raw[4] = kind.byte();
        raw[5] = 0;
        raw[8..12].copy_from_slice(&(used as u32).to_le_bytes());
        raw[12..20].copy_from_slice(&1u64.to_le_bytes());
        raw[20..24].copy_from_slice(&unit.to_le_bytes());
        raw[24..28].copy_from_slice(&0u32.to_le_bytes());
        let crc = BlockHeader::compute_crc(&raw, used);
        raw[28..32].copy_from_slice(&crc.to_le_bytes());
    }
    let units = (given + raw.len()) as u64;
    let (_, allocs) = counted(|| match kind {
        BlockKind::Data => {
            if let Ok(block) = DataBlock::decode(raw, 1, unit, UNIT) {
                let mut prev: Option<&[u8]> = None;
                for (i, (k, v)) in block.iter().enumerate() {
                    if let Some(p) = prev {
                        assert!(p < k, "data block keys not strictly ascending");
                    }
                    prev = Some(k);
                    if i < MAX_SAMPLE_LOOKUPS {
                        assert_eq!(block.get(k), Some(v), "data block get disagrees with iter");
                    }
                }
                let _ = block.get(probe);
            }
        }
        BlockKind::Filter => {
            if let Ok(block) = FilterBlock::decode(raw, 1, unit, UNIT) {
                let _ = block.may_contain(&FILTER_KEY, probe);
            }
        }
        BlockKind::Index => {
            if let Ok(block) = IndexBlock::decode(raw, 1, unit, UNIT) {
                let mut prev: Option<&[u8]> = None;
                for entry in block.iter() {
                    if let Some(p) = prev {
                        assert!(p < entry.key, "index block keys not strictly ascending");
                    }
                    prev = Some(entry.key);
                }
                let _ = block.find(probe);
                let _ = block.find_index(probe);
            }
        }
        BlockKind::Top => {
            if let Ok(block) = TopIndexBlock::decode(raw, 1, unit, UNIT) {
                let mut prev: Option<&[u8]> = None;
                for entry in block.iter() {
                    if let Some(p) = prev {
                        assert!(p < entry.first_key, "top index keys not strictly ascending");
                    }
                    prev = Some(entry.first_key);
                }
                let _ = block.find(probe);
                let _ = block.find_index(probe);
            }
        }
    });
    RUN_ALLOCATIONS.check("view run block allocations", allocs, units);
}

/// Applies one mutation to `bytes`, returning `(changed, may_forge_crc)`.
fn mutate_bytes(bytes: &mut Vec<u8>, input: &mut Input<'_>) -> (bool, bool) {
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
        // Truncate strictly shorter (length check always detects).
        1 if len > 0 => {
            let new_len = input.below(len);
            bytes.truncate(new_len);
            (true, false)
        }
        // Extend with at least one byte (length check always detects).
        2 => {
            let extra = 1 + input.below(64);
            let fill = input.byte();
            let target = len.saturating_add(extra).min(MAX_RUN_BYTES);
            if target > len {
                bytes.resize(target, fill);
                (true, false)
            } else {
                (false, false)
            }
        }
        // Zero-fill a range of bytes. Only a single-byte change is strictly
        // non-forging because a block header's CRC-32C sits inside the header
        // and splits the covered bytes into two disjoint spans.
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
            (changed, changed && (end - at) > 1)
        }
        // Overwrite with input bytes (optionally repairing CRCs).
        4 => {
            let patch = cut(input.piece(), 256);
            if patch.is_empty() {
                return (false, false);
            }
            let at = input.below(len + 1);
            let end = at.saturating_add(patch.len()).min(MAX_RUN_BYTES);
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
                repair_run_header(bytes, 1, false);
                repair_block_crcs(bytes);
            }
            (changed, true)
        }
        // Copy a slice from elsewhere inside the file.
        _ if len > 0 => {
            let from = input.below(len);
            let span = 1 + input.below(256);
            let end = (from + span).min(len);
            let to = input.below(len);
            let copy_len = (end - from).min(len - to);
            let copied = bytes[from..from + copy_len].to_vec();
            let changed = bytes[to..to + copy_len] != copied;
            bytes[to..to + copy_len].copy_from_slice(&copied);
            (changed, true)
        }
        _ => (false, false),
    }
}

/// Mode 2: build a valid sorted run at the small settings, damage it, and
/// verify lookups, scans, and full checks.
fn built_and_damaged_run(input: &mut Input<'_>, given: usize) {
    let filter_bits = if input.bool() { 10 } else { 0 };
    let large_run = input.bool();
    let count = 1 + input.below(32);
    let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for i in 0..count {
        let mut key = cut(input.piece(), 60).to_vec();
        if key.is_empty() && i > 0 {
            key = format!("k{i:03}").into_bytes();
        }
        let val = if input.byte().is_multiple_of(4) {
            None
        } else {
            Some(cut(input.piece(), 256).to_vec())
        };
        model.insert(key, val);
    }

    let disk = SimDisk::new(u64::from(input.byte()), SimClock::new(WALL_BASE));
    let dir = disk.dir("run");
    let mut cfg = small_run_config(filter_bits);
    if large_run {
        cfg.run_bytes = 32 << 10;
    }
    let mut writer = RunWriter::create(Arc::clone(&dir), 1, Lsn(1), Lsn(count as u64), cfg)
        .expect("run writer creates");
    let mut written: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for (k, v) in model {
        if !writer.has_room_for(k.len(), v.as_ref().map(Vec::len)) && writer.entries() > 0 {
            break;
        }
        writer.push(&k, v.as_deref()).expect("sorted push succeeds");
        written.insert(k, v);
    }
    let meta = writer.finish().expect("run writer finishes");
    let name = run_file_name(1);
    let original = disk.read_file("run", &name).expect("finished run exists");
    let mut bytes = original.clone();

    let mutations = input.below(4);
    let mut applied = 0usize;
    let mut forged = false;
    for _ in 0..mutations {
        let (c, f) = mutate_bytes(&mut bytes, input);
        if c {
            applied += 1;
        }
        forged |= f;
    }
    let changed = bytes != original;
    if applied > 1 {
        forged = true;
    }
    if changed {
        write_synced(&*dir, &name, &bytes);
    }

    let probe = cut(input.piece(), 64);
    let units = (given + bytes.len()) as u64;
    let (_, allocs) = counted(|| {
        let opened = RunReader::open_expected(&*dir, &meta, UNIT);
        let reader = match opened {
            Ok(reader) => reader,
            Err(e) => {
                assert_corrupt_run(&e, "damaged open_expected");
                assert!(changed, "undamaged run failed open_expected: {e:?}");
                if let Err(e2) = RunReader::open(&*dir, 1, UNIT) {
                    assert_corrupt_run(&e2, "damaged open");
                }
                return;
            }
        };
        for (k, want) in &written {
            match reader.get(k, &FILTER_KEY) {
                Ok(got) if !forged => assert_eq!(
                    got.as_ref(),
                    Some(want),
                    "damaged run served wrong value for present key"
                ),
                Ok(_) => {}
                Err(e) => assert_corrupt_run(&e, "damaged get"),
            }
        }
        match reader.get(probe, &FILTER_KEY) {
            Ok(got) if !forged => assert_eq!(
                got.as_ref(),
                written.get(probe),
                "damaged run served wrong value for probe key"
            ),
            Ok(_) => {}
            Err(e) => assert_corrupt_run(&e, "damaged probe get"),
        }
        let mut iter = reader.iter();
        let mut scanned = BTreeMap::new();
        let mut scan_ok = true;
        for _ in 0..MAX_SCAN_ENTRIES {
            match iter.next_entry() {
                Ok(Some((k, v))) => {
                    if !forged {
                        assert_eq!(
                            written.get(k).map(Option::as_deref),
                            Some(v),
                            "damaged run scan yielded wrong entry"
                        );
                    }
                    scanned.insert(k.to_vec(), v.map(<[u8]>::to_vec));
                }
                Ok(None) => break,
                Err(e) => {
                    assert_corrupt_run(&e, "damaged iter");
                    scan_ok = false;
                    break;
                }
            }
        }
        if scan_ok && !changed {
            assert_eq!(scanned, written, "undamaged run scan differs from model");
        }
        match reader.check(&FILTER_KEY) {
            Ok(()) => assert!(
                !changed || forged,
                "non-forging run mutation passed RunReader::check undetected"
            ),
            Err(e) => {
                assert_corrupt_run(&e, "damaged check");
                assert!(changed, "undamaged run failed check: {e:?}");
            }
        }
    });
    RUN_ALLOCATIONS.check("view run built allocations", allocs, units);
}

/// Mode 3: damage a flushed `.run` file inside a [`DiskViewStore`] and confirm
/// `Corrupt` errors carry the exact durable damage mark across reopens.
fn store_run_damage(input: &mut Input<'_>, given: usize) {
    let filter_bits = if input.bool() { 10 } else { 0 };
    let clock = SimClock::new(WALL_BASE);
    let disk = SimDisk::new(u64::from(input.byte()), clock.clone());
    let dir = disk.dir("view");
    let cfg = small_store_config(filter_bits);
    let clock_arc: Arc<dyn zr_io::Clock> = Arc::new(clock.clone());

    let mut store =
        DiskViewStore::open_runs_with_clock(Arc::clone(&dir), cfg.clone(), Arc::clone(&clock_arc))
            .expect("fresh disk view store opens");
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let batches = 2 + input.below(5);
    let mut cp = 0u64;
    for b in 0..batches {
        let mut batch = ViewBatch::new();
        let ops = 1 + input.below(4);
        for o in 0..ops {
            let key = format!("k{:02}_{:02}", (b * 3 + o) % 12, input.byte() % 4).into_bytes();
            if input.byte().is_multiple_of(4) && model.contains_key(&key) {
                batch.delete(key.clone());
                model.remove(&key);
            } else {
                let val_len = 8 + input.below(48);
                let val = vec![input.byte(); val_len];
                batch.put(key.clone(), val.clone());
                model.insert(key, val);
            }
        }
        // Keep at least one live entry so flushed runs exist.
        if model.is_empty() {
            batch.put(b"anchor".to_vec(), b"live".to_vec());
            model.insert(b"anchor".to_vec(), b"live".to_vec());
        }
        cp += 1;
        store
            .commit(&batch, Lsn(cp))
            .expect("small valid batch commits");
    }
    for _ in 0..32 {
        if store.step().expect("step succeeds") == 0 {
            break;
        }
    }
    drop(store);

    let highest_manifest = dir
        .list()
        .expect("list")
        .into_iter()
        .filter_map(|n| parse_manifest_name(&n).map(|g| (g, n)))
        .filter(|(g, _)| *g > 0)
        .max_by_key(|(g, _)| *g);
    let mut runs: Vec<String> = if let Some((generation, mname)) = highest_manifest {
        let mbytes = disk.read_file("view", &mname).expect("read manifest");
        let manifest = Manifest::decode(&mbytes, Some(generation)).expect("valid manifest");
        manifest
            .runs
            .into_iter()
            .map(|r| run_file_name(r.meta.header.run))
            .collect()
    } else {
        Vec::new()
    };
    runs.sort();
    runs.dedup();
    let mut changed = false;
    let mut forged = false;
    if !runs.is_empty() {
        let target = &runs[input.below(runs.len())];
        if input.byte() % 8 == 7 {
            dir.remove(target).expect("remove run");
            dir.sync().expect("sync dir");
            changed = true;
        } else {
            let mut bytes = disk.read_file("view", target).expect("read run");
            let (c, f) = mutate_bytes(&mut bytes, input);
            changed = c;
            forged = f;
            if changed {
                write_synced(&*dir, target, &bytes);
            }
        }
    }

    let probe = cut(input.piece(), 32);
    let prefix = cut(input.piece(), 3);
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
                assert!(changed, "undamaged disk view failed open with Corrupt");
                return;
            }
            Err(other) => panic!("unexpected open error after run mutation: {other:?}"),
        };
        let reader = store.reader().expect("disk view provides reader");
        let mut seen_mark = store.damage();
        let mut check_err = |err: StoreError, what: &str| match err {
            StoreError::Corrupt(msg) => {
                let mark = store
                    .damage()
                    .unwrap_or_else(|| panic!("{what}: Corrupt returned without mark: {msg}"));
                assert_eq!(msg, mark, "{what}: error text must equal mark text");
                if let Some(ref prev) = seen_mark {
                    assert_eq!(&mark, prev, "{what}: mark text changed during run");
                } else {
                    seen_mark = Some(mark);
                }
            }
            other => panic!("{what}: expected StoreError::Corrupt, got {other:?}"),
        };

        for (k, want) in &model {
            match store.get(k) {
                Ok(got) if !forged => {
                    assert_eq!(got.as_ref(), Some(want), "store.get served wrong value");
                }
                Ok(_) => {}
                Err(e) => check_err(e, "store.get"),
            }
            match reader.get(k) {
                Ok(got) if !forged => {
                    assert_eq!(got.as_ref(), Some(want), "reader.get served wrong value");
                }
                Ok(_) => {}
                Err(e) => check_err(e, "reader.get"),
            }
        }
        match store.get(probe) {
            Ok(got) if !forged => {
                assert_eq!(got.as_ref(), model.get(probe), "probe get wrong value");
            }
            Ok(_) => {}
            Err(e) => check_err(e, "store.get(probe)"),
        }
        let mut got_all = BTreeMap::new();
        match store.scan(b"", &mut |k, v| {
            got_all.insert(k.to_vec(), v.to_vec());
            true
        }) {
            Ok(()) if !forged => assert_eq!(got_all, model, "store.scan served wrong map"),
            Ok(()) => {}
            Err(e) => check_err(e, "store.scan"),
        }
        let mut got_prefix = Vec::new();
        match reader.scan(prefix, &mut |k, v| {
            got_prefix.push((k.to_vec(), v.to_vec()));
            got_prefix.len() < 8
        }) {
            Ok(()) if !forged => {
                let want: Vec<(Vec<u8>, Vec<u8>)> = model
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .take(8)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                assert_eq!(got_prefix, want, "reader.scan served wrong prefix slice");
            }
            Ok(()) => {}
            Err(e) => check_err(e, "reader.scan"),
        }
        drop(reader);
        drop(store);

        let report =
            DiskViewStore::check_dir_with_clock(&*dir, &clock).expect("offline check completes");
        if changed && !forged {
            assert!(
                !report.is_clean(),
                "non-forging run mutation passed check_dir undetected"
            );
        }
        if let Some(mark) = seen_mark {
            let disk_mark = DiskViewStore::damage_at(&*dir, &cfg)
                .expect("damage_at")
                .expect("DAMAGE persisted on disk");
            assert_eq!(disk_mark, mark, "persisted DAMAGE disagrees with mark text");
            let reopened = DiskViewStore::open_runs_with_clock(
                Arc::clone(&dir),
                cfg.clone(),
                Arc::clone(&clock_arc),
            )
            .expect("marked store reopens refusing");
            assert_eq!(reopened.damage().as_deref(), Some(mark.as_str()));
            let err = reopened
                .get(b"anchor")
                .expect_err("reopened marked store refuses get");
            assert!(matches!(err, StoreError::Corrupt(ref m) if m == &mark));
        }
    });
    RUN_ALLOCATIONS.check("view run store allocations", allocs, units);
}

fn build_sample_run(filter_bits: u32, entries: &[(&[u8], Option<&[u8]>)]) -> Vec<u8> {
    let disk = SimDisk::new(1, SimClock::new(WALL_BASE));
    let dir = disk.dir("seed");
    let mut writer = RunWriter::create(
        Arc::clone(&dir),
        1,
        Lsn(1),
        Lsn(entries.len().max(1) as u64),
        small_run_config(filter_bits),
    )
    .expect("seed run writer");
    for (k, v) in entries {
        writer.push(k, *v).expect("seed push");
    }
    let _ = writer.finish().expect("seed finish");
    disk.read_file("seed", &run_file_name(1))
        .expect("seed run bytes")
}

/// Seed corpus constructed at the small settings with valid unfiltered,
/// filtered, and multi-block runs, individual blocks, and damaged mutations.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // Valid small runs (mode 0).
    let simple: Vec<(&[u8], Option<&[u8]>)> = vec![
        (b"alice", Some(b"10")),
        (b"bob", None),
        (b"carol", Some(b"30")),
    ];
    let unfiltered = build_sample_run(0, &simple);
    let filtered = build_sample_run(10, &simple);

    let owned_keys: Vec<(Vec<u8>, Option<Vec<u8>>)> = (0..40u16)
        .map(|i| {
            let k = format!("key-{i:04}").into_bytes();
            let v = if i.is_multiple_of(5) {
                None
            } else {
                Some(vec![(i & 0xff) as u8; 180])
            };
            (k, v)
        })
        .collect();
    let multi_refs: Vec<(&[u8], Option<&[u8]>)> = owned_keys
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_deref()))
        .collect();
    let multi = build_sample_run(10, &multi_refs);

    for raw in [&unfiltered, &filtered, &multi] {
        out.push(
            Script::new()
                .byte(0)
                .byte(0)
                .byte(0)
                .byte(1)
                .byte(2)
                .piece(b"bob")
                .piece(b"a")
                .piece(b"z")
                .raw(raw)
                .build(),
        );
    }

    // Flipped header byte and flipped data block byte (mode 0).
    let mut bad_hdr = filtered.clone();
    bad_hdr[12] ^= 0x01;
    let mut bad_data = filtered.clone();
    bad_data[UNIT + 40] ^= 0x80;
    for raw in [
        Vec::new(),
        b"ZRVN".to_vec(),
        filtered[..UNIT - 1].to_vec(),
        bad_hdr,
        bad_data,
    ] {
        out.push(
            Script::new()
                .byte(0)
                .byte(0)
                .byte(0)
                .byte(0)
                .byte(0)
                .piece(b"alice")
                .piece(b"")
                .piece(b"")
                .raw(&raw)
                .build(),
        );
    }

    // Valid encoded blocks (mode 1).
    let mut data_raw = Vec::new();
    let mut db = DataBlockBuilder::new(UNIT, UNIT);
    db.push(b"a", Some(b"1")).expect("db push");
    db.push(b"b", None).expect("db push");
    db.finish(1, 1, &mut data_raw).expect("db finish");
    out.push(
        Script::new()
            .byte(1)
            .byte(0)
            .byte(0)
            .byte(0)
            .piece(b"a")
            .raw(&data_raw)
            .build(),
    );

    let mut filter_raw = Vec::new();
    let flt = BloomFilter::build(&[b"a", b"b"], &FILTER_KEY, 10).expect("bloom");
    FilterBlock::encode(&flt, 1, 2, UNIT, &mut filter_raw).expect("filter encode");
    out.push(
        Script::new()
            .byte(1)
            .byte(1)
            .byte(0)
            .byte(1)
            .piece(b"a")
            .raw(&filter_raw)
            .build(),
    );

    let mut index_raw = Vec::new();
    let mut ib = IndexBlockBuilder::new(UNIT, UNIT);
    ib.push(b"a", 1, 1).expect("ib push");
    ib.finish(1, 3, &mut index_raw).expect("ib finish");
    out.push(
        Script::new()
            .byte(1)
            .byte(2)
            .byte(0)
            .byte(2)
            .piece(b"a")
            .raw(&index_raw)
            .build(),
    );

    let mut top_raw = Vec::new();
    let entries = [TopEntry {
        first_key: b"a",
        index_unit: 3,
        index_units: 1,
        filter_unit: 2,
        filter_units: 1,
    }];
    TopIndexBlock::encode(&entries, b"b", 1, 4, UNIT, &mut top_raw).expect("top encode");
    out.push(
        Script::new()
            .byte(1)
            .byte(3)
            .byte(0)
            .byte(3)
            .piece(b"a")
            .raw(&top_raw)
            .build(),
    );

    // Built-and-damaged scripts (mode 2): clean, flip, truncate, extend, zero, overwrite.
    for (filt, large, mut_count, mut_kind) in [
        (0u8, 0u8, 0u8, 0u8),
        (1, 0, 1, 0),
        (1, 1, 1, 1),
        (0, 1, 1, 2),
        (1, 0, 1, 3),
        (1, 1, 1, 4),
    ] {
        out.push(
            Script::new()
                .byte(2)
                .byte(filt)
                .byte(large)
                .byte(3)
                .piece(b"alpha")
                .byte(1)
                .piece(b"one")
                .piece(b"beta")
                .byte(0)
                .piece(b"gamma")
                .byte(1)
                .piece(b"three")
                .piece(b"delta")
                .byte(1)
                .piece(b"four")
                .byte(7)
                .byte(mut_count)
                .byte(mut_kind)
                .u16(12)
                .byte(0x01)
                .piece(b"patch")
                .byte(1)
                .piece(b"beta")
                .build(),
        );
    }

    // Full DiskViewStore run damage scripts (mode 3): flip, truncate, remove, overwrite.
    for (filt, rm_flag, mut_kind) in [(1u8, 0u8, 0u8), (0, 0, 1), (1, 7, 0), (1, 0, 4)] {
        let mut s = Script::new();
        s.byte(3).byte(filt).byte(5).byte(1);
        for b in 0..3u8 {
            s.byte(0)
                .byte(b)
                .byte(1)
                .byte(16)
                .byte(0xaa_u8.wrapping_add(b));
        }
        s.byte(0)
            .byte(rm_flag)
            .byte(mut_kind)
            .u16(UNIT as u16 + 8)
            .byte(0x40)
            .piece(b"corrupt")
            .byte(0)
            .piece(b"k00_00")
            .piece(b"k");
        out.push(s.build());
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
        run(&[1, 0, 1, 0]);
        run(&vec![0x5a; MAX_INPUT_BYTES + 1024]);
    }
}
