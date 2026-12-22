//! Integration tests for sorted runs behind the disk-backed view store seam:
//! manifest validation, write-once lifecycle, flushes and orphan cleanup under
//! full disk, crash-safe open ordering, level-0 stop waits, sleeping scan
//! visitors releasing retired runs, durable damage marks on run and manifest
//! corruption, every simulated fault alone and together, and determinism.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use zero_rs_store::dview::manifest::{
    MANIFEST_HEADER_BYTES, MANIFEST_HEADER_SEALED_BYTES, MANIFEST_TMP, MAX_IDENTITY_BYTES,
    MAX_LEVELS, Manifest, ManifestIdentity, ManifestRun, journal_secret_bytes, manifest_file_name,
    parse_manifest_name, read_manifest_header, run_header_crc,
};
use zero_rs_store::dview::run::{
    RunHeader, RunMeta, RunReader, parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name,
};
use zero_rs_store::dview::{DEFAULT_L0_STOP, DiskViewConfig, DiskViewStore};
use zr_base::{Rng, crc32c};
use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "view";
const JOURNAL: &str = "view/journal";
const UNIT: u64 = 4096;

fn small_runs_config(l0_stop: usize) -> DiskViewConfig {
    DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        app_version: "1.0.0".into(),
        cluster: 7,
        table_bytes: 1 << 10,
        scan_page_bytes: 128,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        block_bytes: 4096,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: *b"0123456789abcdef",
        l0_stop,
        step_bytes: 4096,
        // Set, so that two runs from one seed write the same bytes: a view
        // made under none draws its secret at random.
        journal_secret: 0x6a6f_7572_6e61_6c31,
        ..DiskViewConfig::default()
    }
}

fn open_runs(disk: &SimDisk, cfg: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
        .expect("open_runs")
}

fn put_batch(key: impl AsRef<[u8]>, val: impl AsRef<[u8]>) -> ViewBatch {
    let mut b = ViewBatch::new();
    b.put(key.as_ref().to_vec(), val.as_ref().to_vec());
    b
}

fn sample_run(
    run: u64,
    level: u8,
    keys: (&[u8], &[u8]),
    counts: (u64, u64),
    lsns: (u64, u64),
) -> ManifestRun {
    let (first_key, last_key) = keys;
    let (entries, deletes) = counts;
    let (first_lsn, last_lsn) = lsns;
    let mut header = RunHeader {
        run,
        entries,
        deletes,
        units: 5,
        top_unit: 4,
        top_units: 1,
        first_lsn: Lsn(first_lsn),
        last_lsn: Lsn(last_lsn),
        first_key_len: first_key.len() as u16,
        last_key_len: last_key.len() as u16,
        crc: 0,
    };
    header.crc = run_header_crc(&header);
    ManifestRun {
        level,
        meta: RunMeta {
            header,
            first_key: first_key.to_vec(),
            last_key: last_key.to_vec(),
        },
    }
}

type DynMutator = (&'static str, Box<dyn Fn(&mut [u8])>);
type ModelState = (BTreeMap<Vec<u8>, Vec<u8>>, u64);

fn reseal_header(raw: &mut [u8]) {
    let crc = crc32c(&raw[..MANIFEST_HEADER_SEALED_BYTES]);
    raw[MANIFEST_HEADER_SEALED_BYTES..MANIFEST_HEADER_BYTES].copy_from_slice(&crc.to_le_bytes());
}

fn reseal_body_and_header(raw: &mut [u8]) {
    let body_len = u32::from_le_bytes(raw[96..100].try_into().unwrap()) as usize;
    let body_crc = crc32c(&raw[MANIFEST_HEADER_BYTES..MANIFEST_HEADER_BYTES + body_len]);
    raw[100..104].copy_from_slice(&body_crc.to_le_bytes());
    reseal_header(raw);
}

fn reseal_run_entry_crc(raw: &mut [u8], rec_off: usize) {
    let run = u64::from_le_bytes(raw[rec_off..rec_off + 8].try_into().unwrap());
    let units = u32::from_le_bytes(raw[rec_off + 12..rec_off + 16].try_into().unwrap());
    let entries = u64::from_le_bytes(raw[rec_off + 16..rec_off + 24].try_into().unwrap());
    let deletes = u64::from_le_bytes(raw[rec_off + 24..rec_off + 32].try_into().unwrap());
    let first_lsn = Lsn(u64::from_le_bytes(
        raw[rec_off + 32..rec_off + 40].try_into().unwrap(),
    ));
    let last_lsn = Lsn(u64::from_le_bytes(
        raw[rec_off + 40..rec_off + 48].try_into().unwrap(),
    ));
    let top_unit = u32::from_le_bytes(raw[rec_off + 48..rec_off + 52].try_into().unwrap());
    let top_units = u16::from_le_bytes(raw[rec_off + 52..rec_off + 54].try_into().unwrap());
    let first_key_len = u16::from_le_bytes(raw[rec_off + 54..rec_off + 56].try_into().unwrap());
    let last_key_len = u16::from_le_bytes(raw[rec_off + 56..rec_off + 58].try_into().unwrap());
    let h = RunHeader {
        run,
        entries,
        deletes,
        units,
        top_unit,
        top_units,
        first_lsn,
        last_lsn,
        first_key_len,
        last_key_len,
        crc: 0,
    };
    let crc = run_header_crc(&h);
    raw[rec_off + 58..rec_off + 62].copy_from_slice(&crc.to_le_bytes());
    reseal_body_and_header(raw);
}

fn assert_no_orphans(disk: &SimDisk, what: &str) -> (u64, BTreeSet<u64>) {
    let names = disk.dir(DIR).list().expect("list");
    let mut manifests = Vec::new();
    let mut runs = BTreeSet::new();
    for name in &names {
        assert_ne!(
            name, MANIFEST_TMP,
            "{what}: leftover {MANIFEST_TMP} in {names:?}"
        );
        assert!(
            parse_run_tmp_name(name).is_none(),
            "{what}: leftover temp run {name} in {names:?}"
        );
        assert!(
            !name.ends_with(".unsynced"),
            "{what}: leftover manifest doubt mark {name} in {names:?}"
        );
        if let Some(g) = parse_manifest_name(name) {
            manifests.push(g);
        } else if let Some(r) = parse_run_name(name) {
            runs.insert(r);
        }
    }
    assert_eq!(
        manifests.len(),
        1,
        "{what}: expected exactly one manifest, found {names:?}"
    );
    let gen_num = manifests[0];
    let raw = disk
        .read_file(DIR, &manifest_file_name(gen_num))
        .expect("manifest bytes");
    let decoded = Manifest::decode(&raw, Some(gen_num)).expect("decode manifest");
    let expected: BTreeSet<u64> = decoded.runs.iter().map(|r| r.meta.header.run).collect();
    assert_eq!(
        runs, expected,
        "{what}: disk runs {runs:?} differ from manifest {expected:?}"
    );
    (gen_num, expected)
}

fn read_all(store: &DiskViewStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    store
        .scan(b"", &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
            true
        })
        .expect("scan");
    out
}

fn assert_refuses_all(store: &mut DiskViewStore, expected_text: &str, what: &str) {
    let cp = store.checkpoint();
    assert_eq!(store.damage().as_deref(), Some(expected_text), "{what}");
    let check_err = |res: Result<(), StoreError>, call: &str| match res {
        Err(StoreError::Corrupt(msg)) => assert_eq!(msg, expected_text, "{what}: {call}"),
        other => panic!("{what}: {call} returned {other:?}"),
    };
    check_err(store.get(b"k").map(|_| ()), "get");
    check_err(store.scan(b"", &mut |_, _| true), "scan");
    check_err(
        store.commit(&put_batch(b"z", b"1"), Lsn(cp.0 + 1)),
        "commit",
    );
    check_err(store.step().map(|_| ()), "step");
    check_err(store.check().map(|_| ()), "check");
    let tmp = SimDisk::new(9999, SimClock::new(0));
    check_err(store.backup(&*tmp.dir("bk")).map(|_| ()), "backup");
    let reader: Arc<dyn ViewReader> = store.reader().expect("reader");
    check_err(reader.get(b"k").map(|_| ()), "reader get");
    check_err(reader.scan(b"", &mut |_, _| true), "reader scan");
    assert_eq!(reader.checkpoint(), cp, "{what}");
}

fn verify_durable_mark_after_crash(
    disk: &SimDisk,
    cfg: &DiskViewConfig,
    mut store: DiskViewStore,
    text: &str,
    what: &str,
) {
    let durable = disk.durable_names(DIR);
    assert!(
        durable.iter().any(|n| n == "DAMAGE"),
        "{what}: DAMAGE not durable in {durable:?}"
    );
    assert_refuses_all(&mut store, text, what);
    assert_eq!(
        DiskViewStore::damage_at(&*disk.dir(DIR), cfg).expect("damage_at"),
        Some(text.to_string()),
        "{what}: damage_at"
    );
    let cp = store.checkpoint();
    drop(store);
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.crash();
    let mut reopened = open_runs(disk, cfg);
    assert_eq!(reopened.checkpoint(), cp, "{what}: checkpoint after crash");
    assert_refuses_all(&mut reopened, text, &format!("{what} (after crash)"));
}

fn is_cut_mark_text(text: &str) -> bool {
    text.contains(
        "is marked as damaged: the file DAMAGE of the view's directory is a mark that was cut \
         short",
    )
}

/// Verifies a durable `DAMAGE` mark when corrupting faults (`lost_write`,
/// `misdirected_write`, or `rot`) were active while `DAMAGE.tmp` was written.
/// In that case the durable `DAMAGE` file itself may be zeroed or altered so
/// reopen reports the cut-mark text at checkpoint `0`, while still refusing
/// every call.
fn verify_durable_mark_under_corrupting_faults(
    disk: &SimDisk,
    cfg: &DiskViewConfig,
    mut store: DiskViewStore,
    text: &str,
    what: &str,
) {
    let durable = disk.durable_names(DIR);
    assert!(
        durable.iter().any(|n| n == "DAMAGE"),
        "{what}: DAMAGE not durable in {durable:?}"
    );
    assert_refuses_all(&mut store, text, what);
    let on_disk = DiskViewStore::damage_at(&*disk.dir(DIR), cfg)
        .expect("damage_at")
        .unwrap_or_else(|| panic!("{what}: missing DAMAGE mark on disk"));
    assert!(
        on_disk == text || is_cut_mark_text(&on_disk),
        "{what}: unexpected on-disk mark text: {on_disk}"
    );
    let cp = store.checkpoint();
    drop(store);
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.crash();
    let mut reopened = open_runs(disk, cfg);
    let reopened_text = reopened
        .damage()
        .unwrap_or_else(|| panic!("{what}: reopened store lost damage mark"));
    if reopened_text == text {
        assert_eq!(reopened.checkpoint(), cp, "{what}: checkpoint after crash");
    } else {
        assert!(
            is_cut_mark_text(&reopened_text),
            "{what}: unexpected reopened mark text: {reopened_text}"
        );
        assert_eq!(
            reopened.checkpoint(),
            Lsn(0),
            "{what}: cut mark checkpoint after crash"
        );
    }
    assert_refuses_all(
        &mut reopened,
        &reopened_text,
        &format!("{what} (after crash)"),
    );
}

/// Directory wrapper counting `open` calls targeting `.run` files.
struct CountingOpenDir {
    inner: Arc<dyn Dir>,
    run_opens: Arc<AtomicUsize>,
}

impl Dir for CountingOpenDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if parse_run_name(name).is_some() {
            self.run_opens.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.open(name)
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
        Ok(Arc::new(CountingOpenDir {
            inner: self.inner.subdir(name)?,
            run_opens: Arc::clone(&self.run_opens),
        }))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|d| {
            Arc::new(CountingOpenDir {
                inner: d,
                run_opens: Arc::clone(&self.run_opens),
            }) as Arc<dyn Dir>
        }))
    }
    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }
    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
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

#[test]
fn every_manifest_field_mutated_raw_and_resealed_gives_corrupt() {
    let mut manifest = Manifest::initial(
        4096,
        16384,
        *b"0123456789abcdef",
        journal_secret_bytes(0x0123_4567_89ab_cdef),
        ManifestIdentity {
            partition: 3,
            name: "orders".into(),
            app_version: "1.2.3".into(),
            cluster: 42,
            declared: 1,
        },
    );
    manifest.header.generation = 4;
    manifest.header.position = Lsn(20);
    manifest.header.journal_epoch = 2;
    manifest.header.journal_seq = 17;
    manifest.header.next_run = 10;
    manifest.runs = vec![
        sample_run(3, 0, (b"aa", b"mm"), (5, 1), (1, 10)),
        sample_run(5, 0, (b"bb", b"bb"), (1, 0), (11, 20)),
        sample_run(1, 1, (b"aa", b"ff"), (4, 0), (1, 5)),
        sample_run(2, 1, (b"gg", b"zz"), (4, 1), (6, 15)),
    ];
    manifest.canonical_sort_runs();
    let base = manifest.encode().expect("encode");
    let used = MANIFEST_HEADER_BYTES + manifest.header.body_len as usize;
    assert_eq!(Manifest::decode(&base, Some(4)).expect("decode"), manifest);

    // Every single byte of header and body flipped without resealing must fail.
    for idx in 0..used {
        let mut buf = base.clone();
        buf[idx] ^= 0x01;
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "raw byte flip at offset {idx} accepted"
        );
    }
    // Nonzero trailing padding must fail.
    for idx in [used, used + 1, base.len() / 2, base.len() - 1] {
        let mut buf = base.clone();
        buf[idx] = 0x80;
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "padding byte at {idx} accepted"
        );
    }
    // Every truncation length and extra bytes/units must fail.
    for len in 0..base.len() {
        assert!(
            Manifest::decode(&base[..len], Some(4)).is_err(),
            "truncated manifest of len {len} accepted"
        );
    }
    let mut plus_one = base.clone();
    plus_one.push(0);
    assert!(Manifest::decode(&plus_one, Some(4)).is_err());
    let mut plus_unit = base.clone();
    plus_unit.resize(base.len() + 4096, 0);
    assert!(Manifest::decode(&plus_unit, Some(4)).is_err());

    // Resealed header field mutations (including huge counts/lengths for OOM safety).
    type Mutator = (&'static str, fn(&mut [u8]));
    let header_muts: &[Mutator] = &[
        ("bad magic", |b| b[0] ^= 0xff),
        ("bad version", |b| {
            b[4..8].copy_from_slice(&2u32.to_le_bytes())
        }),
        ("zero generation", |b| {
            b[8..16].copy_from_slice(&0u64.to_le_bytes())
        }),
        ("wrong generation", |b| {
            b[8..16].copy_from_slice(&5u64.to_le_bytes())
        }),
        ("position below run last_lsn", |b| {
            b[16..24].copy_from_slice(&19u64.to_le_bytes())
        }),
        ("zero journal_epoch", |b| {
            b[24..32].copy_from_slice(&0u64.to_le_bytes())
        }),
        ("zero next_run", |b| {
            b[40..48].copy_from_slice(&0u64.to_le_bytes())
        }),
        ("next_run equals max run", |b| {
            b[40..48].copy_from_slice(&5u64.to_le_bytes())
        }),
        ("unit_bytes zero", |b| {
            b[80..84].copy_from_slice(&0u32.to_le_bytes())
        }),
        ("unit_bytes 2048", |b| {
            b[80..84].copy_from_slice(&2048u32.to_le_bytes())
        }),
        ("unit_bytes non-pow2", |b| {
            b[80..84].copy_from_slice(&6000u32.to_le_bytes())
        }),
        ("unit_bytes 131072", |b| {
            b[80..84].copy_from_slice(&131072u32.to_le_bytes())
        }),
        ("block_bytes zero", |b| {
            b[84..88].copy_from_slice(&0u32.to_le_bytes())
        }),
        ("block_bytes unaligned", |b| {
            b[84..88].copy_from_slice(&6000u32.to_le_bytes())
        }),
        ("block_bytes 131072", |b| {
            b[84..88].copy_from_slice(&131072u32.to_le_bytes())
        }),
        ("run_count zero", |b| {
            b[88..92].copy_from_slice(&0u32.to_le_bytes())
        }),
        ("run_count short", |b| {
            b[88..92].copy_from_slice(&3u32.to_le_bytes())
        }),
        ("run_count high", |b| {
            b[88..92].copy_from_slice(&5u32.to_le_bytes())
        }),
        ("run_count u32::MAX", |b| {
            b[88..92].copy_from_slice(&u32::MAX.to_le_bytes())
        }),
        ("identity_len 19", |b| {
            b[92..96].copy_from_slice(&19u32.to_le_bytes())
        }),
        ("identity_len 1025", |b| {
            b[92..96].copy_from_slice(&1025u32.to_le_bytes())
        }),
        ("identity_len u32::MAX", |b| {
            b[92..96].copy_from_slice(&u32::MAX.to_le_bytes())
        }),
        ("identity_len minus 1", |b| {
            let v = u32::from_le_bytes(b[92..96].try_into().unwrap()) - 1;
            b[92..96].copy_from_slice(&v.to_le_bytes());
        }),
        ("body_len below identity", |b| {
            b[96..100].copy_from_slice(&20u32.to_le_bytes())
        }),
        ("body_len u32::MAX", |b| {
            b[96..100].copy_from_slice(&u32::MAX.to_le_bytes())
        }),
        ("body_len minus 1", |b| {
            let v = u32::from_le_bytes(b[96..100].try_into().unwrap()) - 1;
            b[96..100].copy_from_slice(&v.to_le_bytes());
        }),
        ("body_len past file", |b| {
            b[96..100].copy_from_slice(&4096u32.to_le_bytes())
        }),
        ("body_crc flipped", |b| b[100] ^= 0x01),
    ];
    for (name, mutate) in header_muts {
        let mut buf = base.clone();
        mutate(&mut buf);
        reseal_header(&mut buf);
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "resealed header mutation '{name}' accepted"
        );
    }

    // Identity body mutations with resealed body_crc + header_crc.
    let id_off = MANIFEST_HEADER_BYTES;
    let id_muts: &[DynMutator] = &[
        ("id reserved[0]", Box::new(move |b| b[id_off + 13] = 1)),
        ("id reserved[1]", Box::new(move |b| b[id_off + 14] = 1)),
        ("id reserved[2]", Box::new(move |b| b[id_off + 15] = 1)),
        (
            "id name_len short",
            Box::new(move |b| b[id_off + 16..id_off + 18].copy_from_slice(&5u16.to_le_bytes())),
        ),
        (
            "id name_len long",
            Box::new(move |b| b[id_off + 16..id_off + 18].copy_from_slice(&50u16.to_le_bytes())),
        ),
        (
            "id ver_len short",
            Box::new(move |b| b[id_off + 18..id_off + 20].copy_from_slice(&4u16.to_le_bytes())),
        ),
        ("id name bad utf8", Box::new(move |b| b[id_off + 20] = 0xff)),
        ("id ver bad utf8", Box::new(move |b| b[id_off + 26] = 0xff)),
    ];
    for (name, mutate) in id_muts {
        let mut buf = base.clone();
        mutate(&mut buf);
        reseal_body_and_header(&mut buf);
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "resealed identity mutation '{name}' accepted"
        );
    }

    // Per-run entry mutations on run 0 (offset = 108 + identity_len).
    let r0 = MANIFEST_HEADER_BYTES + manifest.header.identity_len as usize;
    // Flipping any byte of the 64-byte fixed record without updating run header CRC must fail
    // (except `level` when moving 0 -> 1 would violate ordering too — test `level` explicitly).
    for rel in 0..64 {
        let mut buf = base.clone();
        buf[r0 + rel] ^= 0x01;
        reseal_body_and_header(&mut buf);
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "resealed run entry byte {rel} accepted"
        );
    }

    // Semantic run-entry mutations WITH run header CRC, body CRC, AND header CRC all resealed.
    let sem_muts: &[DynMutator] = &[
        (
            "run zero",
            Box::new(move |b| b[r0..r0 + 8].copy_from_slice(&0u64.to_le_bytes())),
        ),
        (
            "run == next_run",
            Box::new(move |b| b[r0..r0 + 8].copy_from_slice(&10u64.to_le_bytes())),
        ),
        (
            "level out of range",
            Box::new(move |b| b[r0 + 8] = MAX_LEVELS),
        ),
        ("reserved0 nonzero", Box::new(move |b| b[r0 + 9] = 1)),
        (
            "units too small",
            Box::new(move |b| b[r0 + 12..r0 + 16].copy_from_slice(&3u32.to_le_bytes())),
        ),
        (
            "entries zero",
            Box::new(move |b| b[r0 + 16..r0 + 24].copy_from_slice(&0u64.to_le_bytes())),
        ),
        (
            "deletes > entries",
            Box::new(move |b| b[r0 + 24..r0 + 32].copy_from_slice(&6u64.to_le_bytes())),
        ),
        (
            "first_lsn > last_lsn",
            Box::new(move |b| b[r0 + 32..r0 + 40].copy_from_slice(&11u64.to_le_bytes())),
        ),
        (
            "last_lsn > manifest pos",
            Box::new(move |b| b[r0 + 40..r0 + 48].copy_from_slice(&21u64.to_le_bytes())),
        ),
        (
            "top_unit < 3",
            Box::new(move |b| b[r0 + 48..r0 + 52].copy_from_slice(&2u32.to_le_bytes())),
        ),
        (
            "top_units zero",
            Box::new(move |b| b[r0 + 52..r0 + 54].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "top span mismatch",
            Box::new(move |b| b[r0 + 52..r0 + 54].copy_from_slice(&2u16.to_le_bytes())),
        ),
        ("reserved1 nonzero", Box::new(move |b| b[r0 + 62] = 1)),
        (
            "first_key > last_key",
            Box::new(move |b| {
                b[r0 + 64..r0 + 66].copy_from_slice(b"zz");
            }),
        ),
        (
            "entries == 1 with distinct keys",
            Box::new(move |b| {
                b[r0 + 16..r0 + 24].copy_from_slice(&1u64.to_le_bytes());
                b[r0 + 24..r0 + 32].copy_from_slice(&0u64.to_le_bytes());
            }),
        ),
        (
            "entries > 1 with equal keys",
            Box::new(move |b| {
                b[r0 + 66..r0 + 68].copy_from_slice(b"aa");
            }),
        ),
        (
            "duplicate run number",
            Box::new(move |b| {
                b[r0..r0 + 8].copy_from_slice(&5u64.to_le_bytes());
            }),
        ),
        (
            "L0 descending run number",
            Box::new(move |b| {
                b[r0..r0 + 8].copy_from_slice(&6u64.to_le_bytes());
            }),
        ),
    ];
    for (name, mutate) in sem_muts {
        let mut buf = base.clone();
        mutate(&mut buf);
        reseal_run_entry_crc(&mut buf, r0);
        assert!(
            Manifest::decode(&buf, Some(4)).is_err(),
            "resealed semantic run mutation '{name}' accepted"
        );
    }

    // L1 overlapping keys (entry 3 starts at r0 + 68*3 since every key here is 2 bytes).
    let r3 = r0 + 68 * 3;
    let mut overlap = base.clone();
    overlap[r3 + 64..r3 + 66].copy_from_slice(b"ff");
    reseal_body_and_header(&mut overlap);
    assert!(Manifest::decode(&overlap, Some(4)).is_err());

    // Identity exceeding MAX_IDENTITY_BYTES refused on encode.
    let big_id = ManifestIdentity {
        partition: 0,
        name: "x".repeat(MAX_IDENTITY_BYTES),
        app_version: String::new(),
        cluster: 0,
        declared: 0,
    };
    let mut tmp = Vec::new();
    assert!(matches!(
        big_id.encode(&mut tmp),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn manifest_write_once_identity_unit_epoch_and_map_view_refusal() {
    // Map view directory refused without writing anything.
    for map_file in [
        "view.open",
        "view-00000000000000000000.base",
        "view-00000000000000000001.journal",
    ] {
        let disk = SimDisk::new(1, SimClock::new(0));
        drop(disk.dir(DIR).create(map_file).expect("create"));
        disk.dir(DIR).sync().expect("sync");
        match DiskViewStore::open_runs(disk.dir(DIR), small_runs_config(4)).err() {
            Some(StoreError::Invalid(msg)) => assert!(msg.contains("map view"), "{msg}"),
            other => panic!("expected map view refusal for {map_file}, got {other:?}"),
        }
        assert_eq!(disk.dir(DIR).list().expect("list"), vec![map_file]);
    }

    let disk = SimDisk::new(2, SimClock::new(0));
    disk.record_rewrites();
    let cfg = small_runs_config(4);
    let mut store = open_runs(&disk, &cfg);
    store.commit(&put_batch("a", "1"), Lsn(5)).expect("c1");
    store
        .commit(&put_batch("b", "2"), Lsn(5))
        .expect("c2 (same lsn)");
    drop(store);

    let (gen_num, _) = assert_no_orphans(&disk, "after two flushes");
    let hdr = read_manifest_header(&*disk.dir(DIR), gen_num).expect("read header");
    assert_eq!(hdr.position, Lsn(5));
    assert_eq!(hdr.journal_epoch, 1);
    assert_eq!(hdr.journal_seq, 2);
    assert_eq!(hdr.filter_key, cfg.filter_key);
    assert_eq!(hdr.journal_secret, journal_secret_bytes(cfg.journal_secret));
    assert_eq!(disk.take_rewrites(), []);

    // Identity, secret, and filter key mismatches are Invalid (not damage).
    let bad_configs = [
        DiskViewConfig {
            partition: 9,
            ..cfg.clone()
        },
        DiskViewConfig {
            projection: "other".into(),
            ..cfg.clone()
        },
        DiskViewConfig {
            cluster: 99,
            ..cfg.clone()
        },
        DiskViewConfig {
            app_version: "2.0.0".into(),
            ..cfg.clone()
        },
        DiskViewConfig {
            journal_secret: 123,
            ..cfg.clone()
        },
        DiskViewConfig {
            filter_key: [0xff; 16],
            ..cfg.clone()
        },
    ];
    for bad in bad_configs {
        assert!(
            matches!(
                DiskViewStore::open_runs(disk.dir(DIR), bad),
                Err(StoreError::Invalid(_))
            ),
            "mismatch should return Invalid"
        );
        assert_eq!(
            DiskViewStore::damage_at(&*disk.dir(DIR), &cfg).unwrap(),
            None
        );
    }

    // Empty app_version opens cleanly and preserves stored version; declared updates.
    let relaxed = DiskViewConfig {
        app_version: String::new(),
        reads_only_through_step: true,
        ..cfg.clone()
    };
    let mut store = open_runs(&disk, &relaxed);
    store.commit(&put_batch("c", "3"), Lsn(6)).expect("c3");
    drop(store);
    let (gen_num, _) = assert_no_orphans(&disk, "after declared flip");
    let raw = disk.read_file(DIR, &manifest_file_name(gen_num)).unwrap();
    let decoded = Manifest::decode(&raw, Some(gen_num)).unwrap();
    assert_eq!(decoded.identity.app_version, "1.0.0");
    assert_eq!(decoded.identity.declared, 1);

    // Larger device write_unit refused; smaller accepted.
    disk.set_write_unit(8192);
    assert!(matches!(
        DiskViewStore::open_runs(
            disk.dir(DIR),
            DiskViewConfig {
                block_bytes: 8192,
                step_bytes: 8192,
                journal_segment_bytes: 19 * 8192,
                ..cfg.clone()
            }
        ),
        Err(StoreError::Invalid(_))
    ));
    disk.set_write_unit(4096);

    // Create at 8192 unit, reopen at 4096 unit.
    let disk8 = SimDisk::new(3, SimClock::new(0));
    disk8.set_write_unit(8192);
    let cfg8 = DiskViewConfig {
        block_bytes: 8192,
        run_bytes: 64 << 10,
        step_bytes: 8192,
        journal_segment_bytes: 19 * 8192,
        ..cfg.clone()
    };
    let mut s8 = open_runs(&disk8, &cfg8);
    s8.commit(&put_batch("k", "v"), Lsn(1)).expect("commit");
    drop(s8);
    disk8.set_write_unit(4096);
    let mut s8 = open_runs(&disk8, &cfg8);
    assert_eq!(s8.get(b"k").unwrap(), Some(b"v".to_vec()));
    s8.commit(&put_batch("k2", "v2"), Lsn(2))
        .expect("commit after smaller write_unit reopen");
    while s8.step().expect("step after smaller write_unit reopen") > 0 {}
    drop(s8);
    let s8 = open_runs(&disk8, &cfg8);
    assert_eq!(s8.get(b"k").unwrap(), Some(b"v".to_vec()));
    assert_eq!(s8.get(b"k2").unwrap(), Some(b"v2".to_vec()));
}

#[test]
fn flushes_split_by_run_bytes_handle_empty_and_delete_only_tables_and_step_incrementally() {
    let disk = SimDisk::new(10, SimClock::new(0));
    disk.record_rewrites();
    let cfg = DiskViewConfig {
        run_bytes: 20 << 10,
        table_bytes: 40 << 10,
        step_cap_bytes: 8 << 10,
        ..small_runs_config(16)
    };
    let mut store = open_runs(&disk, &cfg);
    let mut model = BTreeMap::new();
    let mut batch = ViewBatch::new();
    for i in 0..24u32 {
        let k = format!("k/{i:04}").into_bytes();
        let v = vec![i as u8; 1800];
        batch.put(k.clone(), v.clone());
        model.insert(k, v);
    }
    store.commit(&batch, Lsn(1)).expect("big commit");
    // Flush takes multiple incremental steps under step_cap_bytes = 8 KiB.
    let mut steps = 0;
    while store.step().expect("step") > 0 {
        steps += 1;
        assert!(steps < 64, "flush did not converge");
    }
    assert!(steps >= 1, "expected incremental multi-step flush");
    let (_, runs) = assert_no_orphans(&disk, "after multi-run flush");
    assert!(
        runs.len() >= 2,
        "expected table to split into multiple runs: {runs:?}"
    );
    for r in &runs {
        let len = disk.read_file(DIR, &run_file_name(*r)).unwrap().len() as u64;
        assert!(
            len <= cfg.run_bytes,
            "run {r} length {len} exceeded run_bytes {}",
            cfg.run_bytes
        );
    }
    assert_eq!(read_all(&store), model);
    drop(store);

    // Empty batch advancing checkpoint creates a new manifest with no extra run.
    let empty_cfg = small_runs_config(16);
    let disk2 = SimDisk::new(11, SimClock::new(0));
    let mut s2 = open_runs(&disk2, &empty_cfg);
    s2.commit(&put_batch("x", "live"), Lsn(1)).expect("c1");
    let (g1, runs1) = assert_no_orphans(&disk2, "after put");
    s2.commit(&ViewBatch::new(), Lsn(2)).expect("empty advance");
    let (g2, runs2) = assert_no_orphans(&disk2, "after empty advance");
    assert!(g2 > g1);
    assert_eq!(runs2, runs1, "empty table must not write a run file");

    // Delete-only table shadows older put across lookup, scan, and reopen.
    let mut del = ViewBatch::new();
    del.delete("x");
    s2.commit(&del, Lsn(3)).expect("delete-only commit");
    assert_eq!(s2.get(b"x").unwrap(), None);
    assert!(read_all(&s2).is_empty());
    drop(s2);
    disk2.crash();
    let s2 = open_runs(&disk2, &empty_cfg);
    assert_eq!(s2.checkpoint(), Lsn(3));
    assert_eq!(s2.get(b"x").unwrap(), None);
    assert!(read_all(&s2).is_empty());
    assert_eq!(disk.take_rewrites(), []);
}

#[test]
fn full_disk_mid_flush_removes_outputs_at_once_and_recovers_with_zero_orphans() {
    // Test multiple tight room budgets hitting run write, multi-run second run,
    // and MANIFEST.tmp write.
    let mut saw_refused_wait = false;
    for extra_room in [0u64, 4096, 12288, 24576, 36864, 45056, 61440] {
        let what = format!("extra_room={extra_room}");
        let disk = SimDisk::new(20 + extra_room, SimClock::new(0));
        let cfg = DiskViewConfig {
            table_bytes: 16 << 10,
            run_bytes: 20 << 10,
            ..small_runs_config(12)
        };
        let mut store = open_runs(&disk, &cfg);
        store
            .commit(&put_batch("seed", "ok"), Lsn(1))
            .expect("seed");
        // Commit a multi-run batch that freezes once journal write completes.
        let mut big = ViewBatch::new();
        for i in 0..16u32 {
            big.put(format!("row/{i:03}"), vec![i as u8; 1200]);
        }
        // Leave enough room for the journal record write (which lives in an
        // already-prepared segment, so 0 new bytes), plus `extra_room` for the flush.
        disk.set_room(Some(extra_room));
        store
            .commit(&big, Lsn(2))
            .unwrap_or_else(|e| panic!("{what}: journal append should succeed: {e}"));
        assert!(
            !store.is_failed(),
            "{what}: full disk during flush must not stop store"
        );
        // Zero orphans left on disk immediately after the failed flush!
        let (_, before_runs) = assert_no_orphans(&disk, &format!("{what} while full"));

        // If the flush is still owed, a second freezing commit refuses with StorageFull
        // without stopping the store and still leaves zero orphans.
        if store.stats().frozen_bytes > 0 {
            let mut next = ViewBatch::new();
            for i in 0..16u32 {
                next.put(format!("more/{i:03}"), vec![0xaa; 1200]);
            }
            match store.commit(&next, Lsn(3)) {
                Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::StorageFull => {}
                Err(StoreError::Full(_)) => {}
                other => panic!("{what}: expected no-room refusal, got {other:?}"),
            }
            assert!(
                !store.is_failed(),
                "{what}: wait refusal must not stop store"
            );
            assert_no_orphans(&disk, &format!("{what} after refused wait"));
            saw_refused_wait = true;
        }

        // Restore room: flush finishes without restart and leaves zero orphans.
        disk.set_room(None);
        store.step().expect("step after room restored");
        assert_eq!(store.stats().frozen_bytes, 0, "{what}");
        let (_, after_runs) = assert_no_orphans(&disk, &format!("{what} after recovery"));
        assert!(!after_runs.is_empty(), "{what}");
        if before_runs.is_empty() && extra_room < 24576 {
            // Aborted run number 1 was never reused (monotonic allocation).
            assert!(
                *after_runs.iter().min().unwrap() >= 2,
                "{what}: run numbers reused: {after_runs:?}"
            );
        }
        assert_eq!(store.get(b"seed").unwrap(), Some(b"ok".to_vec()));
        assert_eq!(store.get(b"row/015").unwrap(), Some(vec![15u8; 1200]));
        drop(store);
        disk.crash();
        let reopened = open_runs(&disk, &cfg);
        assert_eq!(reopened.checkpoint(), Lsn(2), "{what}");
        assert_eq!(reopened.get(b"row/000").unwrap(), Some(vec![0u8; 1200]));
        assert_eq!(reopened.get(b"row/015").unwrap(), Some(vec![15u8; 1200]));
    }

    assert!(
        saw_refused_wait,
        "expected at least one full-disk flush to refuse a wait"
    );

    // If `remove` fails during a full-disk flush abort, the leftover temp orphan
    // is swept automatically once room returns and the next manifest succeeds.
    let disk = SimDisk::new(98, SimClock::new(0));
    let cfg = small_runs_config(8);
    let mut store = open_runs(&disk, &cfg);
    disk.set_room(Some(0));
    disk.fail_next_removes_in(DIR, 2);
    store
        .commit(&put_batch("k1", vec![1u8; 64]), Lsn(1))
        .unwrap();
    assert!(!store.is_failed());
    assert!(
        disk.dir(DIR)
            .list()
            .unwrap()
            .iter()
            .any(|n| parse_run_tmp_name(n).is_some()),
        "injected remove failure should leave one temp orphan before sweep"
    );
    disk.set_room(None);
    store.step().expect("flush succeeds after room returns");
    assert_no_orphans(&disk, "after manifest sweep of failed-abort temp orphan");

    // Pre-existing stray orphan run and temp run are also swept after the next manifest.
    let disk = SimDisk::new(99, SimClock::new(0));
    let cfg = small_runs_config(8);
    let mut store = open_runs(&disk, &cfg);
    drop(disk.dir(DIR).create(&run_file_name(77)).unwrap());
    drop(disk.dir(DIR).create(&run_tmp_name(78)).unwrap());
    disk.dir(DIR).sync().unwrap();
    store
        .commit(&put_batch("clean", "sweep"), Lsn(1))
        .expect("commit");
    assert_no_orphans(&disk, "after manifest sweep of leftover orphans");
}

#[test]
fn open_syncs_dir_before_removing_and_survives_crash_keep_cache_at_every_flush_and_drain_step() {
    let cfg = small_runs_config(3);

    // Phase 1: crash_keep_cache at every step of a flush (commit 2), and
    // Phase 2: crash_keep_cache at every step of an L0->L1 drain + flush (commit 4).
    for (phase, pre_commits) in [("flush", 1u64), ("l0_drain", 3u64)] {
        let base_steps = {
            let disk = SimDisk::new(300 + pre_commits, SimClock::new(0));
            let mut store = open_runs(&disk, &cfg);
            for i in 1..=pre_commits {
                store
                    .commit(&put_batch(format!("k{i}"), vec![i as u8; 80]), Lsn(i))
                    .expect("pre");
            }
            drop(store);
            let steps = IoSteps::new();
            let mut store =
                DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone()).expect("reopen");
            let before = steps.count();
            store
                .commit(
                    &put_batch(format!("k{}", pre_commits + 1), vec![9u8; 80]),
                    Lsn(pre_commits + 1),
                )
                .expect("target commit");
            (before, steps.count())
        };
        let (start_step, end_step) = base_steps;
        assert!(end_step > start_step + 4, "{phase}: too few steps");

        let mut saw_remove_in_open = false;
        for step in (start_step + 1)..=end_step {
            let build = |seed: u64| {
                let disk = SimDisk::new(seed, SimClock::new(0));
                disk.record_rewrites();
                let mut store = open_runs(&disk, &cfg);
                for i in 1..=pre_commits {
                    store
                        .commit(&put_batch(format!("k{i}"), vec![i as u8; 80]), Lsn(i))
                        .expect("pre");
                }
                drop(store);
                let crash_disk = disk.clone();
                let steps = IoSteps::crash_at(step, move || crash_disk.crash_process());
                let mut store = DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone())
                    .expect("reopen");
                let _ = store.commit(
                    &put_batch(format!("k{}", pre_commits + 1), vec![9u8; 80]),
                    Lsn(pre_commits + 1),
                );
                assert!(steps.crashed(), "{phase} step {step} did not fire");
                drop(store);
                disk
            };

            // Measure open trace and verify DirSync strictly precedes any Remove.
            let open_total = {
                let disk = build(400 + step);
                let steps = IoSteps::new();
                let store = DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone())
                    .expect("open after crash_process");
                assert_eq!(store.damage(), None, "{phase} step {step}");
                let trace = steps.trace();
                if let Some(first_rm) = trace.iter().position(|k| *k == StepKind::Remove) {
                    saw_remove_in_open = true;
                    let first_sync = trace
                        .iter()
                        .position(|k| *k == StepKind::DirSync)
                        .expect("DirSync must occur before Remove");
                    assert!(
                        first_sync < first_rm,
                        "{phase} step {step}: Remove before DirSync in {trace:?}"
                    );
                }
                steps.count()
            };

            // Now crash (independent directory entry survival!) at every step of open.
            for ostep in 1..=open_total {
                for mix in 0..3u64 {
                    let what = format!(
                        "{phase} step {step}/{end_step} ostep {ostep}/{open_total} mix {mix}"
                    );
                    let disk = build(1000 + step * 31 + ostep * 7 + mix);
                    disk.set_faults(Faults {
                        crash_keep: (1, 2),
                        crash_tear: (1, 2),
                        crash_tear_block: (1, 1),
                        crash_scramble: (1, 1),
                        crash_lose_dir: (1, 2),
                        ..Faults::default()
                    });
                    let crash_disk = disk.clone();
                    let steps = IoSteps::crash_at(ostep, move || crash_disk.crash());
                    let _ = DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone());
                    assert!(steps.crashed(), "{what}");

                    // A durable manifest MUST still exist on disk!
                    let durable = disk.durable_names(DIR);
                    assert!(
                        durable.iter().any(|n| parse_manifest_name(n).is_some()),
                        "{what}: lost all durable manifests! durable={durable:?}"
                    );

                    // Clean reopen must succeed unmarked with whole batches.
                    let reopened = open_runs(&disk, &cfg);
                    assert_eq!(reopened.damage(), None, "{what}");
                    let cp = reopened.checkpoint().0;
                    assert!(
                        cp == pre_commits || cp == pre_commits + 1,
                        "{what}: bad checkpoint {cp}"
                    );
                    for i in 1..=pre_commits {
                        assert_eq!(
                            reopened.get(format!("k{i}").as_bytes()).unwrap(),
                            Some(vec![i as u8; 80]),
                            "{what}: missing k{i}"
                        );
                    }
                    assert_eq!(disk.take_rewrites(), [], "{what}");
                }
            }
        }
        assert!(
            saw_remove_in_open,
            "{phase}: expected at least one open sweep"
        );
    }
}

#[test]
fn open_treats_runs_or_journal_without_manifest_and_corrupt_or_missing_runs_as_damage() {
    let cfg = small_runs_config(8);

    // 1. Orphan `.run` with no manifest -> opens marked, file untouched.
    let disk = SimDisk::new(501, SimClock::new(0));
    drop(disk.dir(DIR).create(&run_file_name(1)).unwrap());
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    let text = store.damage().expect("run without manifest must mark");
    assert!(disk.dir(DIR).exists(&run_file_name(1)).unwrap());
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "run without manifest");

    // 2. Orphan `.run.tmp` with no manifest -> opens marked, file untouched.
    let disk = SimDisk::new(502, SimClock::new(0));
    drop(disk.dir(DIR).create(&run_tmp_name(2)).unwrap());
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    let text = store.damage().expect("run.tmp without manifest must mark");
    assert!(disk.dir(DIR).exists(&run_tmp_name(2)).unwrap());
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "run.tmp without manifest");

    // 3. Journal with no manifest (manifest deleted) -> opens marked.
    let disk = SimDisk::new(503, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("a", "1"), Lsn(1)).unwrap();
    drop(s);
    for name in disk.dir(DIR).list().unwrap() {
        if parse_manifest_name(&name).is_some() || parse_run_name(&name).is_some() {
            disk.dir(DIR).remove(&name).unwrap();
        }
    }
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    let text = store.damage().expect("journal without manifest must mark");
    assert!(!disk.dir(JOURNAL).list().unwrap().is_empty());
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "journal without manifest");

    // 4. Journal with no manifest opened through IoSteps must mark without creating MANIFEST-1.
    let disk = SimDisk::new(504, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("a", "1"), Lsn(1)).unwrap();
    drop(s);
    for name in disk.dir(DIR).list().unwrap() {
        if parse_manifest_name(&name).is_some() || parse_run_name(&name).is_some() {
            disk.dir(DIR).remove(&name).unwrap();
        }
    }
    disk.dir(DIR).sync().unwrap();
    let steps = IoSteps::new();
    let store = DiskViewStore::open_runs_with_clock(
        steps.wrap(disk.dir(DIR)),
        cfg.clone(),
        Arc::new(disk.clock()),
    )
    .expect("open_runs");
    assert!(
        store.damage().is_some(),
        "IoSteps journal without manifest must mark"
    );
    assert!(
        disk.dir(DIR)
            .list()
            .unwrap()
            .iter()
            .all(|n| parse_manifest_name(n).is_none()),
        "IoSteps open must not create a fresh manifest beside an existing journal"
    );

    // 5. Empty journal/ subdir with no manifest -> opens marked.
    let disk = SimDisk::new(505, SimClock::new(0));
    let _ = disk.dir(DIR).subdir("journal").unwrap();
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    assert!(
        store.damage().is_some(),
        "empty journal dir without manifest must mark"
    );

    // 6. Zero-generation manifest -> opens marked.
    let disk = SimDisk::new(506, SimClock::new(0));
    drop(
        disk.dir(DIR)
            .create("MANIFEST-00000000000000000000")
            .unwrap(),
    );
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    assert!(
        store.damage().is_some(),
        "zero-generation manifest must mark"
    );

    // 7. Corrupt highest manifest beside valid older manifest -> NO fallback!
    let disk = SimDisk::new(507, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("a", "1"), Lsn(1)).unwrap();
    drop(s);
    let (g, _) = assert_no_orphans(&disk, "before corrupt newer manifest");
    let mut bad_next = disk.dir(DIR).create(&manifest_file_name(g + 1)).unwrap();
    bad_next.write_at(0, &[0x55u8; 4096]).unwrap();
    bad_next.sync().unwrap();
    drop(bad_next);
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    let text = store
        .damage()
        .expect("must not fall back to older manifest");
    assert!(
        text.contains(&format!("file {} at unit 0", g + 1)),
        "{text}"
    );
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "corrupt newer manifest");

    // 8. Manifest naming a missing run file -> opens marked.
    let disk = SimDisk::new(508, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("a", "1"), Lsn(1)).unwrap();
    drop(s);
    disk.dir(DIR).remove(&run_file_name(1)).unwrap();
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    let text = store.damage().expect("missing run must mark");
    assert!(text.contains("file 1 at unit 0"), "{text}");
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "missing run");

    // 9. Aborted first creation leaving only MANIFEST.tmp -> opens fresh cleanly.
    let disk = SimDisk::new(509, SimClock::new(0));
    let mut f = disk.dir(DIR).create(MANIFEST_TMP).unwrap();
    f.write_at(0, b"partial").unwrap();
    drop(f);
    disk.dir(DIR).sync().unwrap();
    let store = open_runs(&disk, &cfg);
    assert_eq!(store.damage(), None);
    assert_no_orphans(&disk, "after cleaning aborted initial MANIFEST.tmp");

    // 10. O3: open never opens any `.run` file.
    let disk = SimDisk::new(510, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    for i in 1..=10u64 {
        s.commit(&put_batch(format!("key/{i:02}"), "val"), Lsn(i))
            .unwrap();
    }
    drop(s);
    let run_opens = Arc::new(AtomicUsize::new(0));
    let wrapped = Arc::new(CountingOpenDir {
        inner: disk.dir(DIR),
        run_opens: Arc::clone(&run_opens),
    });
    let s = DiskViewStore::open_runs(wrapped, cfg.clone()).unwrap();
    assert_eq!(
        run_opens.load(Ordering::Relaxed),
        0,
        "open must not open any run file"
    );
    assert_eq!(s.get(b"key/05").unwrap(), Some(b"val".to_vec()));
    assert!(run_opens.load(Ordering::Relaxed) >= 1);
    drop(s);

    // 11. O0: marked open leaves orphan files untouched and opens zero runs.
    let disk = SimDisk::new(511, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("k", "v"), Lsn(1)).unwrap();
    drop(s);
    assert!(disk.corrupt(DIR, &run_file_name(1), UNIT + 35, 0x01));
    let s = open_runs(&disk, &cfg);
    assert!(s.get(b"k").is_err());
    drop(s);
    drop(disk.dir(DIR).create(&run_file_name(999)).unwrap());
    disk.dir(DIR).sync().unwrap();
    let run_opens = Arc::new(AtomicUsize::new(0));
    let wrapped = Arc::new(CountingOpenDir {
        inner: disk.dir(DIR),
        run_opens: Arc::clone(&run_opens),
    });
    let s = DiskViewStore::open_runs(wrapped, cfg).unwrap();
    assert!(s.damage().is_some());
    assert_eq!(run_opens.load(Ordering::Relaxed), 0);
    assert!(disk.dir(DIR).exists(&run_file_name(999)).unwrap());
}

#[test]
fn level0_stop_makes_next_freezing_commit_wait_and_counts_waits() {
    for l0_stop in [2usize, 4, DEFAULT_L0_STOP] {
        let disk = SimDisk::new(600 + l0_stop as u64, SimClock::new(0));
        let cfg = DiskViewConfig {
            table_bytes: 16 << 10,
            run_bytes: 64 << 10,
            level0_runs: l0_stop + 1,
            ..small_runs_config(l0_stop)
        };
        let mut store = open_runs(&disk, &cfg);
        let mut model = BTreeMap::new();
        let mut lsn = 0u64;

        // Fill exactly `l0_stop` tables into level 0; none of them should wait.
        for i in 0..l0_stop {
            lsn += 1;
            let k = format!("k/{i:03}").into_bytes();
            let v = vec![i as u8; 17 << 10];
            store
                .commit(&put_batch(&k, &v), Lsn(lsn))
                .expect("flush L0");
            model.insert(k, v);
        }
        assert_eq!(store.stats().waits, 0, "l0_stop={l0_stop}: waited early");

        // A small commit that does NOT freeze must not wait even at l0_stop.
        lsn += 1;
        store
            .commit(&put_batch("tiny", "ok"), Lsn(lsn))
            .expect("tiny");
        model.insert(b"tiny".to_vec(), b"ok".to_vec());
        assert_eq!(
            store.stats().waits,
            0,
            "l0_stop={l0_stop}: non-freezing commit waited"
        );

        // Next commit that would freeze MUST wait and count the wait.
        lsn += 1;
        let k = b"trigger".to_vec();
        let v = vec![0x7f; 17 << 10];
        store.commit(&put_batch(&k, &v), Lsn(lsn)).expect("trigger");
        model.insert(k, v);
        assert_eq!(
            store.stats().waits,
            1,
            "l0_stop={l0_stop}: wait not counted"
        );

        let (g, _) = assert_no_orphans(&disk, "after L0 stop drain");
        let raw = disk.read_file(DIR, &manifest_file_name(g)).unwrap();
        let manifest = Manifest::decode(&raw, Some(g)).unwrap();
        let l0 = manifest.runs.iter().filter(|r| r.level == 0).count();
        let l1 = manifest.runs.iter().filter(|r| r.level == 1).count();
        assert!(l0 <= l0_stop, "l0_stop={l0_stop}: l0={l0}");
        assert!(l1 >= 1, "l0_stop={l0_stop}: expected L1 runs after drain");
        assert_eq!(read_all(&store), model);
    }

    // Deleting every key and triggering a level-0 stop wait reads as absent cleanly.
    let disk = SimDisk::new(650, SimClock::new(0));
    let cfg = small_runs_config(2);
    let mut store = open_runs(&disk, &cfg);
    store.commit(&put_batch("only", "val"), Lsn(1)).unwrap();
    let mut del = ViewBatch::new();
    del.delete("only");
    store.commit(&del, Lsn(2)).unwrap();
    store.commit(&put_batch("fresh", "v2"), Lsn(3)).unwrap();
    assert_eq!(store.stats().waits, 1);
    assert_eq!(store.get(b"only").unwrap(), None);
    assert_eq!(store.get(b"fresh").unwrap(), Some(b"v2".to_vec()));
    assert_no_orphans(&disk, "after all-deleted L0 drain");

    // Full disk during an L0 rewriting merge inside wait() refuses without stopping and leaves no orphans.
    let disk = SimDisk::new(651, SimClock::new(0));
    let cfg = small_runs_config(2);
    let mut store = open_runs(&disk, &cfg);
    store
        .commit(&put_batch("a", vec![1u8; 64]), Lsn(1))
        .unwrap();
    store
        .commit(&put_batch("a", vec![2u8; 64]), Lsn(2))
        .unwrap();
    // Commit 3 promotes run 1 to L1 and flushes run 3 so both L0 runs overlap L1.
    store
        .commit(&put_batch("a", vec![3u8; 64]), Lsn(3))
        .unwrap();
    assert_eq!(store.stats().waits, 1);
    disk.set_room(Some(4096));
    match store.commit(&put_batch("b", vec![4u8; 64]), Lsn(4)) {
        Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::StorageFull => {}
        Err(StoreError::Full(_)) => {}
        other => panic!("expected no-room refusal during L0 merge, got {other:?}"),
    }
    assert!(!store.is_failed());
    assert_eq!(store.stats().waits, 2);
    assert_no_orphans(&disk, "after full disk during L0 merge");
    disk.set_room(None);
    store
        .commit(&put_batch("b", vec![4u8; 64]), Lsn(4))
        .unwrap();
    assert_eq!(store.stats().waits, 3);
    assert_no_orphans(&disk, "after L0 merge recovery");
    assert_eq!(store.get(b"a").unwrap(), Some(vec![3u8; 64]));
    assert_eq!(store.get(b"b").unwrap(), Some(vec![4u8; 64]));
}

#[test]
fn sleeping_scan_visitor_does_not_pin_old_version_runs_on_disk() {
    let disk = SimDisk::new(700, SimClock::new(0));
    let cfg = DiskViewConfig {
        scan_page_bytes: 64,
        ..small_runs_config(2)
    };
    let mut store = open_runs(&disk, &cfg);
    let mut b1 = ViewBatch::new();
    for i in 0..4u32 {
        b1.put(format!("key/{i:02}"), vec![1u8; 64]);
    }
    store.commit(&b1, Lsn(1)).unwrap();
    let mut b2 = ViewBatch::new();
    for i in 0..8u32 {
        b2.put(format!("key/{i:02}"), vec![2u8; 64]);
    }
    store.commit(&b2, Lsn(2)).unwrap();
    // Commit 3 promotes run 1 to L1 and flushes run 3 so both L0 runs overlap L1.
    let mut b3 = ViewBatch::new();
    for i in 0..8u32 {
        b3.put(format!("key/{i:02}"), vec![3u8; 64]);
    }
    store.commit(&b3, Lsn(3)).unwrap();
    assert_eq!(store.stats().waits, 1);
    let (old_gen, old_runs) = assert_no_orphans(&disk, "before scan");
    assert_eq!(old_runs.len(), 3);

    let reader: Arc<dyn ViewReader> = store.reader().expect("reader");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (wake_tx, wake_rx) = mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let mut keys = Vec::new();
        reader
            .scan(b"key/", &mut |k, _| {
                if keys.is_empty() {
                    entered_tx.send(()).unwrap();
                    let _ = wake_rx.recv();
                }
                keys.push(k.to_vec());
                true
            })
            .expect("scan");
        keys
    });
    entered_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("visitor entered");

    // While the visitor sleeps, commit 4 triggers a rewriting merge retiring all `old_runs`.
    store
        .commit(&put_batch("key/08", vec![4u8; 64]), Lsn(4))
        .unwrap();
    assert_eq!(store.stats().waits, 2);
    assert_eq!(store.stats().merges, 1);
    assert_eq!(store.stats().frozen_bytes, 0);

    // Count files on disk BEFORE waking the visitor: old runs and manifest are gone.
    let names_while_sleeping = disk.dir(DIR).list().unwrap();
    assert!(
        !names_while_sleeping.contains(&manifest_file_name(old_gen)),
        "old manifest still present while visitor slept: {names_while_sleeping:?}"
    );
    for old_run in &old_runs {
        assert!(
            !names_while_sleeping.contains(&run_file_name(*old_run)),
            "old run {old_run} still on disk while visitor slept: {names_while_sleeping:?}"
        );
    }

    drop(wake_tx);
    let keys = handle.join().expect("scanner join");
    assert_eq!(keys.len(), 9, "expected all 9 keys scanned: {keys:?}");
}

#[test]
fn damage_from_rot_lost_write_and_misdirected_write_is_marked_and_refused_after_crash() {
    let cfg = DiskViewConfig {
        run_bytes: 32 << 10,
        ..small_runs_config(2)
    };

    // Helper: corrupt unit 1 (data block) of run 1 with one of three damage patterns.
    #[derive(Clone, Copy, Debug)]
    enum Kind {
        Rot,
        LostWrite,
        MisdirectedWrite,
    }
    let prepare_damaged_run = |seed: u64, kind: Kind| -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let mut s = open_runs(&disk, &cfg);
        let mut b = ViewBatch::new();
        // Put enough entries so run 1 stays a single run (< l0_stop = 2) with 2 data blocks (units 1 and 2).
        for i in 0..8u32 {
            b.put(format!("key/{i:02}"), vec![i as u8 + 1; 700]);
        }
        s.commit(&b, Lsn(1)).unwrap();
        drop(s);
        let (_, runs) = assert_no_orphans(&disk, "single run with two data blocks");
        assert_eq!(runs.len(), 1, "expected all 8 entries in a single run");
        let rname = run_file_name(1);
        match kind {
            Kind::Rot => {
                assert!(disk.corrupt(DIR, &rname, UNIT + 40, 0x20));
            }
            Kind::LostWrite => {
                // Zero out durable data unit 1 (what a lost write leaves on empty-created file).
                let orig = disk.read_file(DIR, &rname).unwrap();
                for i in 0..UNIT as usize {
                    let b = orig[UNIT as usize + i];
                    if b != 0 {
                        assert!(disk.corrupt(DIR, &rname, UNIT + i as u64, b));
                    }
                }
            }
            Kind::MisdirectedWrite => {
                // Copy valid CRC-sealed data block from unit 2 onto unit 1 (self-placement catch).
                let orig = disk.read_file(DIR, &rname).unwrap();
                assert!(orig.len() >= 3 * UNIT as usize);
                for i in 0..UNIT as usize {
                    let diff = orig[UNIT as usize + i] ^ orig[2 * UNIT as usize + i];
                    if diff != 0 {
                        assert!(disk.corrupt(DIR, &rname, UNIT + i as u64, diff));
                    }
                }
            }
        }
        disk
    };

    for (kidx, kind) in [Kind::Rot, Kind::LostWrite, Kind::MisdirectedWrite]
        .into_iter()
        .enumerate()
    {
        // Lookup
        let disk = prepare_damaged_run(800 + kidx as u64 * 10, kind);
        let store = open_runs(&disk, &cfg);
        let Err(StoreError::Corrupt(text)) = store.get(b"key/00") else {
            panic!("{kind:?} lookup did not return Corrupt");
        };
        assert!(
            text.contains("a lookup found it in file 1 at unit 1"),
            "{text}"
        );
        verify_durable_mark_after_crash(&disk, &cfg, store, &text, &format!("{kind:?} lookup"));

        // Scan
        let disk = prepare_damaged_run(801 + kidx as u64 * 10, kind);
        let store = open_runs(&disk, &cfg);
        let Err(StoreError::Corrupt(text)) = store.scan(b"", &mut |_, _| true) else {
            panic!("{kind:?} scan did not return Corrupt");
        };
        assert!(
            text.contains("a scan found it in file 1 at unit 1"),
            "{text}"
        );
        verify_durable_mark_after_crash(&disk, &cfg, store, &text, &format!("{kind:?} scan"));

        // Check
        let disk = prepare_damaged_run(802 + kidx as u64 * 10, kind);
        let store = open_runs(&disk, &cfg);
        let Err(StoreError::Corrupt(text)) = store.check() else {
            panic!("{kind:?} check did not return Corrupt");
        };
        assert!(
            text.contains("a check found it in file 1 at unit 1"),
            "{text}"
        );
        verify_durable_mark_after_crash(&disk, &cfg, store, &text, &format!("{kind:?} check"));

        // L0->L1 rewriting merge inside wait() reads run 1 after it moved to L1.
        let disk = prepare_damaged_run(803 + kidx as u64 * 10, kind);
        let mut store = open_runs(&disk, &cfg);
        store.commit(&put_batch("key/00", "v2"), Lsn(2)).unwrap();
        // Commit 3 moves corrupted run 1 to L1 without reading it and flushes run 3.
        store.commit(&put_batch("key/01", "v3"), Lsn(3)).unwrap();
        // Commit 4 triggers a rewriting merge over overlapping runs 2, 3, and 1.
        let Err(StoreError::Corrupt(text)) = store.commit(&put_batch("key/02", "v4"), Lsn(4))
        else {
            panic!("{kind:?} L0 merge did not return Corrupt");
        };
        assert!(
            text.contains("the work of the store behind the journal found it in file 1 at unit 1"),
            "{text}"
        );
        verify_durable_mark_after_crash(&disk, &cfg, store, &text, &format!("{kind:?} drain"));

        // Open (corrupt manifest)
        let disk = SimDisk::new(804 + kidx as u64 * 10, SimClock::new(0));
        let mut s = open_runs(&disk, &cfg);
        s.commit(&put_batch("k", "v"), Lsn(1)).unwrap();
        drop(s);
        let (g, _) = assert_no_orphans(&disk, "before manifest damage");
        let mname = manifest_file_name(g);
        match kind {
            Kind::Rot => {
                assert!(disk.corrupt(DIR, &mname, 16, 0x01));
            }
            Kind::LostWrite => {
                let orig = disk.read_file(DIR, &mname).unwrap();
                for (i, &b) in orig.iter().enumerate() {
                    if b != 0 {
                        assert!(disk.corrupt(DIR, &mname, i as u64, b));
                    }
                }
            }
            Kind::MisdirectedWrite => {
                // Overwrite manifest header with unit 0 of run 1 (`ZRVN` instead of `ZRVM`).
                let orig = disk.read_file(DIR, &mname).unwrap();
                let run0 = disk.read_file(DIR, &run_file_name(1)).unwrap();
                for i in 0..UNIT as usize {
                    let diff = orig[i] ^ run0[i];
                    if diff != 0 {
                        assert!(disk.corrupt(DIR, &mname, i as u64, diff));
                    }
                }
            }
        }
        let store = open_runs(&disk, &cfg);
        let text = store.damage().expect("damaged manifest must open marked");
        assert!(
            text.contains(&format!(
                "the opening of the store behind the journal found it in file {g} at unit 0"
            )),
            "{text}"
        );
        verify_durable_mark_after_crash(&disk, &cfg, store, &text, &format!("{kind:?} open"));
    }

    // Also exercise SimDisk's built-in probabilistic `rot`, `lost_write`, `misdirected_write`.
    let mut hit_real = [0u32; 3];
    for (idx, faults) in [
        Faults {
            rot: (1, 2),
            ..Faults::default()
        },
        Faults {
            lost_write: (1, 2),
            ..Faults::default()
        },
        Faults {
            misdirected_write: (1, 2),
            ..Faults::default()
        },
    ]
    .into_iter()
    .enumerate()
    {
        for seed in 0..12u64 {
            let disk = SimDisk::new(900 + idx as u64 * 100 + seed, SimClock::new(0));
            if idx != 0 {
                disk.set_faults(faults.clone());
            }
            let mut s = open_runs(&disk, &cfg);
            let mut b = ViewBatch::new();
            for i in 0..8u32 {
                b.put(format!("p/{i:02}"), vec![i as u8; 600]);
            }
            if s.commit(&b, Lsn(1)).is_err() {
                continue;
            }
            drop(s);
            disk.crash();
            disk.set_faults(if idx == 0 {
                faults.clone()
            } else {
                Faults::default()
            });
            let s = match DiskViewStore::open_runs_with_clock(
                disk.dir(DIR),
                cfg.clone(),
                Arc::new(disk.clock()),
            ) {
                Ok(s) => s,
                Err(StoreError::Io(_)) => continue,
                Err(e) => panic!("unexpected open error: {e}"),
            };
            if let Some(text) = s.damage() {
                disk.set_faults(Faults::default());
                verify_durable_mark_after_crash(&disk, &cfg, s, &text, "real fault open");
                hit_real[idx] += 1;
                break;
            }
            match s.check() {
                Err(StoreError::Corrupt(text)) => {
                    disk.set_faults(Faults::default());
                    verify_durable_mark_after_crash(&disk, &cfg, s, &text, "real fault check");
                    hit_real[idx] += 1;
                    break;
                }
                Ok(_) | Err(StoreError::Io(_)) => {}
                Err(e) => panic!("unexpected check error: {e}"),
            }
        }
    }
    assert!(
        hit_real.iter().all(|&c| c > 0),
        "expected every real SimDisk fault to trigger a durable mark: {hit_real:?}"
    );

    // read_fail returns Io and never writes a DAMAGE mark.
    let disk = SimDisk::new(1200, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("rf", "val"), Lsn(1)).unwrap();
    disk.fail_next_reads_in(DIR, 1);
    assert!(matches!(s.get(b"rf"), Err(StoreError::Io(_))));
    assert_eq!(s.damage(), None);
    assert!(!disk.dir(DIR).exists("DAMAGE").unwrap());
    assert_eq!(s.get(b"rf").unwrap(), Some(b"val".to_vec()));

    // Failed mark write stops store, next open finds rot again and marks it.
    let disk = prepare_damaged_run(1201, Kind::Rot);
    let store = open_runs(&disk, &cfg);
    disk.fail_next_creates_in(DIR, 1);
    let Err(StoreError::Corrupt(text)) = store.get(b"key/00") else {
        panic!("expected Corrupt on rotted run");
    };
    assert!(text.contains("could not be recorded"), "{text}");
    assert!(store.is_failed());
    drop(store);
    disk.crash();
    let store = open_runs(&disk, &cfg);
    assert_eq!(store.damage(), None);
    let Err(StoreError::Corrupt(text2)) = store.get(b"key/00") else {
        panic!("expected Corrupt on reopen");
    };
    verify_durable_mark_after_crash(&disk, &cfg, store, &text2, "mark after failed write");
}

#[test]
fn every_fault_alone_and_all_together_against_runs() {
    let base_tear = Faults {
        crash_tear_block: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    let clean_cases = [
        (
            "crash_keep",
            Faults {
                crash_keep: (1, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_tear",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_lose",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_lose_dir",
            Faults {
                crash_lose_dir: (1, 2),
                ..base_tear.clone()
            },
        ),
        (
            "crash_keep_cache",
            Faults {
                crash_keep_cache: (1, 2),
                ..base_tear.clone()
            },
        ),
        (
            "sync_fail",
            Faults {
                sync_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "write_fail",
            Faults {
                write_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "dir_sync_fail",
            Faults {
                dir_sync_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "create_fail",
            Faults {
                create_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "rename_fail",
            Faults {
                rename_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "remove_fail",
            Faults {
                remove_fail: (1, 10),
                ..base_tear.clone()
            },
        ),
        (
            "set_len_fail",
            Faults {
                set_len_fail: (1, 10),
                ..base_tear.clone()
            },
        ),
        (
            "full",
            Faults {
                full: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "read_fail",
            Faults {
                read_fail: (1, 10),
                ..base_tear.clone()
            },
        ),
        (
            "stall",
            Faults {
                stall: (1, 8),
                stall_for: (1_000, 10_000),
                ..base_tear.clone()
            },
        ),
        (
            "all_non_corrupting",
            Faults {
                crash_lose_dir: (1, 4),
                crash_keep_cache: (1, 4),
                sync_fail: (1, 25),
                write_fail: (1, 25),
                dir_sync_fail: (1, 25),
                create_fail: (1, 25),
                rename_fail: (1, 25),
                remove_fail: (1, 20),
                set_len_fail: (1, 20),
                full: (1, 25),
                read_fail: (1, 20),
                stall: (1, 15),
                stall_for: (1_000, 5_000),
                ..base_tear.clone()
            },
        ),
    ];

    let default_light = DiskViewConfig {
        max_batch_bytes: 1 << 20,
        journal_segment_bytes: 259 * UNIT,
        ..DiskViewConfig::default()
    };

    for (cidx, (label, faults)) in clean_cases.into_iter().enumerate() {
        for seed in 0..10u64 {
            let cfg = if seed == 9 {
                default_light.clone()
            } else {
                small_runs_config(4)
            };
            let what = format!("{label} seed {seed}");
            let disk = SimDisk::new(2000 + cidx as u64 * 100 + seed, SimClock::new(0));
            disk.record_rewrites();
            disk.set_faults(faults.clone());
            let mut rng = Rng::new(seed ^ 0x4444_1234 ^ (cidx as u64));
            let mut acked = BTreeMap::<Vec<u8>, Vec<u8>>::new();
            let mut acked_cp = 0u64;
            let mut in_doubt: Option<ModelState> = None;

            for _round in 0..4 {
                disk.set_room(None);
                disk.set_faults(faults.clone());
                let mut store = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
                    Ok(s) => s,
                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected open error: {e}"),
                };
                assert_eq!(store.damage(), None, "{what}: opened marked");

                // Read with read_fail temporarily off to validate state against model.
                disk.set_faults(Faults {
                    read_fail: (0, 1),
                    ..faults.clone()
                });
                let found = read_all(&store);
                let found_cp = store.checkpoint().0;
                if let Some((ref dm, dcp)) = in_doubt
                    && found == *dm
                    && found_cp == dcp
                {
                    acked = dm.clone();
                    acked_cp = dcp;
                } else {
                    assert_eq!((found, found_cp), (acked.clone(), acked_cp), "{what}");
                }
                in_doubt = None;
                disk.set_faults(faults.clone());

                for _ in 0..10 {
                    let mut batch = ViewBatch::new();
                    for _ in 0..rng.range(1, 4) {
                        let k = format!("k/{:02}", rng.below(12)).into_bytes();
                        let len = rng.below(600) as usize;
                        let mut v = vec![0u8; len];
                        rng.fill(&mut v);
                        batch.put(k, v);
                    }
                    if rng.chance(1, 3) {
                        batch.delete(format!("k/{:02}", rng.below(12)));
                    }
                    let next_cp = acked_cp + rng.below(3);
                    match store.commit(&batch, Lsn(next_cp)) {
                        Ok(()) => {
                            for (k, v) in &batch.puts {
                                acked.insert(k.clone(), v.clone());
                            }
                            for k in &batch.deletes {
                                acked.remove(k);
                            }
                            acked_cp = next_cp;
                            if rng.chance(1, 2) {
                                let probe = format!("k/{:02}", rng.below(12)).into_bytes();
                                match store.get(&probe) {
                                    Ok(v) => assert_eq!(v.as_ref(), acked.get(&probe), "{what}"),
                                    Err(StoreError::Io(_)) => {}
                                    Err(e) => panic!("{what}: unexpected get error: {e}"),
                                }
                            }
                            if store.is_failed() {
                                break;
                            }
                            if rng.chance(1, 3) && store.step().is_err() && store.is_failed() {
                                break;
                            }
                        }
                        Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                            if store.is_failed() {
                                let mut dm = acked.clone();
                                for (k, v) in &batch.puts {
                                    dm.insert(k.clone(), v.clone());
                                }
                                for k in &batch.deletes {
                                    dm.remove(k);
                                }
                                in_doubt = Some((dm, next_cp));
                                break;
                            }
                            // Refused without stopping (e.g., full disk): restore room and continue.
                            disk.set_room(None);
                        }
                        Err(e) => panic!("{what}: unexpected commit error: {e}"),
                    }
                }
                drop(store);
                disk.crash();
            }

            // Final clean reopen: faults off, room restored.
            disk.set_room(None);
            disk.set_faults(Faults::default());
            let store = open_runs(&disk, &cfg);
            assert_eq!(store.damage(), None, "{what}: final open marked");
            let found = read_all(&store);
            let found_cp = store.checkpoint().0;
            let ok = (found == acked && found_cp == acked_cp)
                || in_doubt
                    .as_ref()
                    .is_some_and(|(dm, dcp)| found == *dm && found_cp == *dcp);
            assert!(ok, "{what}: final state mismatch");
            assert_eq!(disk.take_rewrites(), [], "{what}");
        }
    }

    // Corrupting faults (rot, lost_write, misdirected_write) alone and combined:
    // never serve a wrong value; every Corrupt marks DAMAGE (unless mark write fails).
    let corrupt_cases = [
        (
            "rot_only",
            Faults {
                rot: (1, 15),
                ..base_tear.clone()
            },
        ),
        (
            "lost_write_only",
            Faults {
                lost_write: (1, 15),
                ..base_tear.clone()
            },
        ),
        (
            "misdirected_only",
            Faults {
                misdirected_write: (1, 15),
                ..base_tear.clone()
            },
        ),
        (
            "all_faults_combined",
            Faults {
                rot: (1, 30),
                lost_write: (1, 30),
                misdirected_write: (1, 30),
                sync_fail: (1, 35),
                write_fail: (1, 35),
                dir_sync_fail: (1, 35),
                create_fail: (1, 35),
                rename_fail: (1, 35),
                remove_fail: (1, 30),
                full: (1, 35),
                read_fail: (1, 30),
                crash_lose_dir: (1, 6),
                crash_keep_cache: (1, 6),
                ..base_tear
            },
        ),
    ];
    for (cidx, (label, faults)) in corrupt_cases.into_iter().enumerate() {
        let cfg = small_runs_config(4);
        for seed in 0..8u64 {
            let what = format!("{label} seed {seed}");
            let disk = SimDisk::new(5000 + cidx as u64 * 100 + seed, SimClock::new(0));
            disk.set_faults(faults.clone());
            let mut rng = Rng::new(seed ^ 0xbeef_0000 ^ (cidx as u64));
            let mut acked = BTreeMap::<Vec<u8>, Vec<u8>>::new();
            let mut acked_cp = 0u64;
            let mut in_doubt: Option<ModelState> = None;

            'rounds: for _ in 0..4 {
                disk.set_room(None);
                let mut store = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
                    Ok(s) => s,
                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected open error: {e}"),
                };
                if let Some(text) = store.damage() {
                    if !store.is_failed() {
                        disk.set_room(None);
                        disk.set_faults(Faults::default());
                        verify_durable_mark_under_corrupting_faults(
                            &disk, &cfg, store, &text, &what,
                        );
                    }
                    break 'rounds;
                }
                let mut scanned = BTreeMap::new();
                match store.scan(b"", &mut |k, v| {
                    scanned.insert(k.to_vec(), v.to_vec());
                    true
                }) {
                    Ok(()) => {
                        let cp = store.checkpoint().0;
                        // Under lost_write/rot on the unvouched tail journal record,
                        // the tail record may be cut (checkpoint <= acked_cp); otherwise
                        // every returned value must never disagree with committed history.
                        if cp == acked_cp {
                            assert_eq!(scanned, acked, "{what}: wrong data served silently");
                        } else if let Some((ref dm, dcp)) = in_doubt
                            && cp == dcp
                        {
                            assert_eq!(scanned, *dm, "{what}: wrong in-doubt data served");
                            acked = dm.clone();
                            acked_cp = dcp;
                        } else if cp < acked_cp {
                            // Unvouched last journal record lost; resync model to cut state.
                            acked = scanned;
                            acked_cp = cp;
                        } else {
                            panic!("{what}: checkpoint jumped ahead {cp} > {acked_cp}");
                        }
                        in_doubt = None;
                    }
                    Err(StoreError::Corrupt(text)) => {
                        if !store.is_failed() {
                            disk.set_room(None);
                            disk.set_faults(Faults::default());
                            verify_durable_mark_under_corrupting_faults(
                                &disk, &cfg, store, &text, &what,
                            );
                        }
                        break 'rounds;
                    }
                    Err(StoreError::Io(_)) => {
                        drop(store);
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected scan error: {e}"),
                }

                for _ in 0..8 {
                    let mut batch = ViewBatch::new();
                    let k = format!("k/{:02}", rng.below(10)).into_bytes();
                    let mut v = vec![0u8; 400];
                    rng.fill(&mut v);
                    batch.put(k, v);
                    let next_cp = acked_cp + 1;
                    match store.commit(&batch, Lsn(next_cp)) {
                        Ok(()) => {
                            for (k, v) in &batch.puts {
                                acked.insert(k.clone(), v.clone());
                            }
                            acked_cp = next_cp;
                            if store.damage().is_some() || store.is_failed() {
                                break;
                            }
                        }
                        Err(StoreError::Corrupt(text)) => {
                            if !store.is_failed() {
                                disk.set_room(None);
                                disk.set_faults(Faults::default());
                                verify_durable_mark_under_corrupting_faults(
                                    &disk, &cfg, store, &text, &what,
                                );
                            }
                            break 'rounds;
                        }
                        Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                            if store.is_failed() {
                                let mut dm = acked.clone();
                                for (k, v) in &batch.puts {
                                    dm.insert(k.clone(), v.clone());
                                }
                                in_doubt = Some((dm, next_cp));
                                break;
                            }
                            disk.set_room(None);
                        }
                        Err(e) => panic!("{what}: unexpected commit error: {e}"),
                    }
                }
                disk.crash();
            }
        }
    }
}

#[test]
fn same_seed_produces_byte_identical_runs_and_manifests() {
    let run_once = || -> BTreeMap<String, Vec<u8>> {
        let disk = SimDisk::new(777, SimClock::new(0));
        let cfg = small_runs_config(4);
        let mut store = open_runs(&disk, &cfg);
        let mut rng = Rng::new(0x1234_5678);
        for step in 1..=20u64 {
            let mut b = ViewBatch::new();
            for _ in 0..4 {
                let k = format!("key/{:02}", rng.below(15)).into_bytes();
                let mut v = vec![0u8; rng.range(10, 500) as usize];
                rng.fill(&mut v);
                b.put(k, v);
            }
            if rng.chance(1, 3) {
                b.delete(format!("key/{:02}", rng.below(15)));
            }
            store.commit(&b, Lsn(step)).expect("commit");
        }
        drop(store);
        let mut snapshot = BTreeMap::new();
        for name in disk.dir(DIR).list().unwrap() {
            if let Some(bytes) = disk.read_file(DIR, &name) {
                snapshot.insert(name, bytes);
            }
        }
        snapshot
    };
    let first = run_once();
    let second = run_once();
    assert!(!first.is_empty());
    assert_eq!(
        first, second,
        "run and manifest files must be deterministic"
    );
}

#[derive(Clone, Default)]
struct FullFaultFlags {
    journal_write: Arc<AtomicBool>,
    run_sync: Arc<AtomicBool>,
    run_rename: Arc<AtomicBool>,
    run_dir_sync: Arc<AtomicBool>,
}

struct FaultInjectFile {
    inner: Box<dyn File>,
    fail_write: Option<Arc<AtomicBool>>,
    fail_sync: Option<Arc<AtomicBool>>,
}

impl File for FaultInjectFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self
            .fail_write
            .as_ref()
            .is_some_and(|flag| flag.swap(false, Ordering::SeqCst))
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected journal write full",
            ));
        }
        self.inner.write_at(offset, data)
    }
    fn sync(&mut self) -> io::Result<()> {
        if self
            .fail_sync
            .as_ref()
            .is_some_and(|flag| flag.swap(false, Ordering::SeqCst))
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected run sync full",
            ));
        }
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

struct FaultInjectDir {
    inner: Arc<dyn Dir>,
    in_journal: bool,
    flags: FullFaultFlags,
}

impl Dir for FaultInjectDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.open(name)?;
        if self.in_journal {
            Ok(Box::new(FaultInjectFile {
                inner: file,
                fail_write: Some(Arc::clone(&self.flags.journal_write)),
                fail_sync: None,
            }))
        } else {
            Ok(file)
        }
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.create(name)?;
        if !self.in_journal && parse_run_tmp_name(name).is_some() {
            Ok(Box::new(FaultInjectFile {
                inner: file,
                fail_write: None,
                fail_sync: Some(Arc::clone(&self.flags.run_sync)),
            }))
        } else {
            Ok(file)
        }
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if !self.in_journal
            && parse_run_tmp_name(from).is_some()
            && self.flags.run_rename.swap(false, Ordering::SeqCst)
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected run rename full",
            ));
        }
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        if !self.in_journal && self.flags.run_dir_sync.swap(false, Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected dir sync full",
            ));
        }
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(FaultInjectDir {
            inner: self.inner.subdir(name)?,
            in_journal: self.in_journal || name == "journal",
            flags: self.flags.clone(),
        }))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|d| {
            Arc::new(FaultInjectDir {
                inner: d,
                in_journal: self.in_journal || name == "journal",
                flags: self.flags.clone(),
            }) as Arc<dyn Dir>
        }))
    }
    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }
    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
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

/// Directory wrapper intentionally inheriting the default `open_subdir` (`Unsupported`).
struct NoOpenSubdirDir {
    inner: Arc<dyn Dir>,
}

impl Dir for NoOpenSubdirDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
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
        Ok(Arc::new(NoOpenSubdirDir {
            inner: self.inner.subdir(name)?,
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

#[test]
fn journal_storage_full_during_step_poisons_store() {
    let disk = SimDisk::new(910, SimClock::new(0));
    let flags = FullFaultFlags::default();
    let wrapped: Arc<dyn Dir> = Arc::new(FaultInjectDir {
        inner: disk.dir(DIR),
        in_journal: false,
        flags: flags.clone(),
    });
    let cfg = DiskViewConfig {
        table_bytes: 128 << 10,
        max_batch_bytes: 1024,
        journal_segment_bytes: 8 * UNIT,
        ..small_runs_config(4)
    };
    let mut store =
        DiskViewStore::open_runs_with_clock(wrapped, cfg, Arc::new(disk.clock())).expect("open");

    // Each tiny commit writes 2 units (mark + frame) after the 1-unit header:
    // commit 1 -> tail 3, commit 2 -> tail 5 (>= half of 8, prepares seg 2),
    // commit 3 -> tail 7 (polls seg 2 to Made without writing its header yet).
    for i in 1..=3u64 {
        store
            .commit(&put_batch(format!("k{i}"), "v"), Lsn(i))
            .expect("commit");
    }
    assert!(
        disk.dir(JOURNAL)
            .exists("00000000000000000002.jseg")
            .expect("exists seg 2")
    );
    flags.journal_write.store(true, Ordering::SeqCst);
    let err = store.step().expect_err("tend write_header must fail");
    assert!(
        matches!(err, StoreError::Io(ref io) if io.kind() == io::ErrorKind::StorageFull),
        "unexpected error: {err:?}"
    );
    assert!(
        !flags.journal_write.load(Ordering::SeqCst),
        "expected injected journal write fault to fire"
    );
    assert!(
        store.is_failed(),
        "journal StorageFull during step must poison the store"
    );
    assert!(matches!(store.step(), Err(StoreError::Io(_))));
    assert!(matches!(
        store.commit(&put_batch("late", "v"), Lsn(4)),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn run_sync_and_rename_storage_full_stop_store_in_step_and_wait() {
    // 1. File::sync returning StorageFull during step() stops the store.
    {
        let disk = SimDisk::new(911, SimClock::new(0));
        let flags = FullFaultFlags::default();
        let wrapped: Arc<dyn Dir> = Arc::new(FaultInjectDir {
            inner: disk.dir(DIR),
            in_journal: false,
            flags: flags.clone(),
        });
        let cfg = DiskViewConfig {
            table_bytes: 1000,
            step_cap_bytes: 12 << 10,
            run_bytes: 32 << 10,
            ..small_runs_config(4)
        };
        let mut store = DiskViewStore::open_runs_with_clock(wrapped, cfg, Arc::new(disk.clock()))
            .expect("open");
        let mut b = ViewBatch::new();
        b.put("a", vec![1u8; 600]);
        b.put("b", vec![2u8; 600]);
        store.commit(&b, Lsn(1)).expect("commit pauses mid-flush");
        assert!(!store.is_failed());

        flags.run_sync.store(true, Ordering::SeqCst);
        let err = store.step().expect_err("run file.sync full must fail");
        assert!(
            matches!(err, StoreError::Io(ref io) if io.kind() == io::ErrorKind::StorageFull),
            "unexpected error: {err:?}"
        );
        assert!(!flags.run_sync.load(Ordering::SeqCst));
        assert!(store.is_failed());
        assert!(matches!(store.step(), Err(StoreError::Io(_))));
        assert!(matches!(
            store.commit(&put_batch("c", "v"), Lsn(2)),
            Err(StoreError::Io(_))
        ));
    }

    // 2. File::sync, Dir::rename, and Dir::sync returning StorageFull during
    //    commit() wait() all stop the store instead of treating it as recoverable.
    for (idx, kind) in ["sync", "rename", "dir_sync"].into_iter().enumerate() {
        let disk = SimDisk::new(912 + idx as u64, SimClock::new(0));
        let flags = FullFaultFlags::default();
        let wrapped: Arc<dyn Dir> = Arc::new(FaultInjectDir {
            inner: disk.dir(DIR),
            in_journal: false,
            flags: flags.clone(),
        });
        let cfg = DiskViewConfig {
            run_bytes: 32 << 10,
            ..small_runs_config(2)
        };
        let mut store = DiskViewStore::open_runs_with_clock(wrapped, cfg, Arc::new(disk.clock()))
            .expect("open");
        store.commit(&put_batch("k1", "v1"), Lsn(1)).expect("c1");
        store.commit(&put_batch("k1", "v2"), Lsn(2)).expect("c2");
        // Commit 3 promotes run 1 to L1 and flushes run 3 so commit 4 must rewrite.
        store.commit(&put_batch("k1", "v3"), Lsn(3)).expect("c3");
        assert!(!store.is_failed());

        match kind {
            "sync" => flags.run_sync.store(true, Ordering::SeqCst),
            "rename" => flags.run_rename.store(true, Ordering::SeqCst),
            _ => flags.run_dir_sync.store(true, Ordering::SeqCst),
        }
        let err = store
            .commit(&put_batch("k1", "v4"), Lsn(4))
            .expect_err("wait merge must fail");
        assert!(
            matches!(err, StoreError::Io(ref io) if io.kind() == io::ErrorKind::StorageFull),
            "{kind}: unexpected error: {err:?}"
        );
        assert!(store.is_failed(), "{kind}: store must be poisoned");
        assert_eq!(store.checkpoint(), Lsn(3), "{kind}: commit 4 not applied");
        assert!(matches!(
            store.commit(&put_batch("k1", "v5"), Lsn(4)),
            Err(StoreError::Io(_))
        ));
    }
}

#[test]
fn max_key_bytes_above_u16_max_is_rejected_at_open() {
    let disk = SimDisk::new(920, SimClock::new(0));
    let too_big = DiskViewConfig {
        max_key_bytes: usize::from(u16::MAX) + 1,
        ..small_runs_config(4)
    };
    let err = DiskViewStore::open_runs(disk.dir(DIR), too_big).err();
    assert!(matches!(err, Some(StoreError::Invalid(_))), "{err:?}");
    assert!(disk.dir(DIR).list().expect("list").is_empty());

    let at_limit = DiskViewConfig {
        max_key_bytes: usize::from(u16::MAX),
        ..small_runs_config(4)
    };
    let _ok = DiskViewStore::open_runs(disk.dir(DIR), at_limit).expect("u16::MAX allowed");
}

#[test]
fn unsupported_open_subdir_and_spare_only_journal_never_create_manifest() {
    let cfg = small_runs_config(4);

    // 1. Empty directory behind a wrapper without open_subdir fails without creating MANIFEST-1.
    let disk = SimDisk::new(930, SimClock::new(0));
    let wrapped: Arc<dyn Dir> = Arc::new(NoOpenSubdirDir {
        inner: disk.dir(DIR),
    });
    let err = DiskViewStore::open_runs(wrapped, cfg.clone()).err();
    assert!(
        matches!(err, Some(StoreError::Io(ref io)) if io.kind() == io::ErrorKind::Unsupported),
        "{err:?}"
    );
    assert!(disk.dir(DIR).list().expect("list").is_empty());

    // 2. Existing journal with no manifest behind NoOpenSubdirDir also leaves zero MANIFEST-1.
    let disk = SimDisk::new(931, SimClock::new(0));
    let mut s = open_runs(&disk, &cfg);
    s.commit(&put_batch("a", "1"), Lsn(1)).expect("commit");
    drop(s);
    for name in disk.dir(DIR).list().expect("list") {
        if parse_manifest_name(&name).is_some() || parse_run_name(&name).is_some() {
            disk.dir(DIR).remove(&name).expect("remove");
        }
    }
    disk.dir(DIR).sync().expect("sync");
    let wrapped: Arc<dyn Dir> = Arc::new(NoOpenSubdirDir {
        inner: disk.dir(DIR),
    });
    let err = DiskViewStore::open_runs(wrapped, cfg.clone()).err();
    assert!(
        matches!(err, Some(StoreError::Io(ref io)) if io.kind() == io::ErrorKind::Unsupported),
        "{err:?}"
    );
    assert!(disk.dir(DIR).list().expect("list").is_empty());

    // 3. Spare-only journal segment with no manifest opens marked with zero manifest written.
    let disk = SimDisk::new(932, SimClock::new(0));
    let jdir = disk.dir(DIR).subdir("journal").expect("subdir");
    let mut seg = jdir
        .create("00000000000000000001.jseg")
        .expect("create spare");
    seg.write_at(0, &vec![0u8; cfg.journal_segment_bytes as usize])
        .expect("write");
    seg.sync().expect("sync");
    drop(seg);
    jdir.sync().expect("jdir sync");
    disk.dir(DIR).sync().expect("dir sync");
    let store = open_runs(&disk, &cfg);
    assert!(store.damage().is_some());
    assert!(
        disk.dir(DIR)
            .list()
            .expect("list")
            .iter()
            .all(|n| parse_manifest_name(n).is_none())
    );
}

#[test]
fn backup_overwrites_stale_target_run_and_marks_wrong_length_source_run() {
    let cfg = small_runs_config(4);
    let disk = SimDisk::new(940, SimClock::new(0));
    let mut store = open_runs(&disk, &cfg);
    store
        .commit(&put_batch("k1", "val1"), Lsn(1))
        .expect("commit");
    let (gen_num, runs) = assert_no_orphans(&disk, "source before backup");
    assert_eq!(runs.len(), 1);
    let rname = run_file_name(1);
    let src_bytes = disk.read_file(DIR, &rname).expect("src run bytes");

    // Pre-populate backup target with corrupt bytes under the same run name.
    let bk_disk = SimDisk::new(941, SimClock::new(0));
    let bk1 = bk_disk.dir("bk1");
    let mut planted = bk1.create(&rname).expect("create stale");
    planted.write_at(0, &[0xAB; 4096]).expect("write stale");
    planted.sync().expect("sync stale");
    drop(planted);
    let mut old_mf = bk1.create(&manifest_file_name(1)).expect("create old mf");
    old_mf.write_at(0, &[0xCD; 4096]).expect("write old mf");
    old_mf.sync().expect("sync old mf");
    drop(old_mf);
    bk1.sync().expect("sync bk1");

    let backed_at = store.backup(&*bk1).expect("backup overwrites stale run");
    assert_eq!(backed_at, Lsn(1));
    assert_eq!(bk_disk.read_file("bk1", &rname).unwrap(), src_bytes);
    let mf_raw = bk_disk
        .read_file("bk1", &manifest_file_name(gen_num))
        .expect("manifest in backup");
    let decoded = Manifest::decode(&mf_raw, Some(gen_num)).expect("decode backup manifest");
    assert_eq!(decoded.runs.len(), 1);
    let reader =
        RunReader::open_expected(&*bk1, &decoded.runs[0].meta, UNIT as usize).expect("open run");
    reader.check(&cfg.filter_key).expect("check backup run");
    assert!(!bk1.exists(&manifest_file_name(1)).expect("old mf swept"));

    // Truncated source run -> backup reports Corrupt and persists DAMAGE.
    let mut src = disk.dir(DIR).open(&rname).expect("open src");
    let orig_len = src.len().expect("len");
    src.set_len(orig_len - UNIT).expect("truncate");
    src.sync().expect("sync truncated");
    drop(src);
    let bk2 = bk_disk.dir("bk2");
    let Err(StoreError::Corrupt(text)) = store.backup(&*bk2) else {
        panic!("expected Corrupt on truncated source run backup");
    };
    verify_durable_mark_after_crash(&disk, &cfg, store, &text, "truncated source backup");

    // Extended source run -> backup also reports Corrupt and persists DAMAGE.
    let disk2 = SimDisk::new(942, SimClock::new(0));
    let mut store2 = open_runs(&disk2, &cfg);
    store2
        .commit(&put_batch("k1", "val1"), Lsn(1))
        .expect("commit");
    let mut src2 = disk2.dir(DIR).open(&rname).expect("open src2");
    let orig_len2 = src2.len().expect("len2");
    src2.set_len(orig_len2 + UNIT).expect("extend");
    src2.sync().expect("sync extended");
    drop(src2);
    let bk3 = bk_disk.dir("bk3");
    let Err(StoreError::Corrupt(text2)) = store2.backup(&*bk3) else {
        panic!("expected Corrupt on extended source run backup");
    };
    verify_durable_mark_after_crash(&disk2, &cfg, store2, &text2, "extended source backup");
}

#[test]
fn failed_manifest_dir_sync_survives_process_restart_and_machine_crash() {
    let cfg = small_runs_config(DEFAULT_L0_STOP);
    let m1 = manifest_file_name(1);
    let m1_mark = format!("{m1}.unsynced");
    let m2 = manifest_file_name(2);
    let m2_mark = format!("{m2}.unsynced");

    // 1. Fresh MANIFEST-1 dir.sync() fails -> process-only restart (page cache kept)
    //    re-persists MANIFEST-1 before clearing its doubt mark, surviving a later crash.
    let mut saw_dropped_initial = false;
    for seed in 1u64..=64 {
        let disk = SimDisk::new(seed, SimClock::new(100));
        disk.fail_next_dir_syncs_in(DIR, 1);
        let err =
            DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
                .err()
                .expect("fresh open fails when initial manifest dir sync fails");
        assert!(matches!(err, StoreError::Io(_)), "seed {seed}: {err:?}");
        assert!(disk.dir(DIR).exists(&m1).expect("exists m1"));
        assert!(disk.dir(DIR).exists(&m1_mark).expect("exists m1 mark"));
        let was_dropped = !disk.durable_names(DIR).contains(&m1);
        if was_dropped {
            saw_dropped_initial = true;
        }

        disk.fail_next_dir_syncs_in(DIR, 0);
        let mut store = open_runs(&disk, &cfg);
        assert_eq!(store.damage(), None, "seed {seed}: unexpected damage");
        assert!(
            disk.durable_names(DIR).contains(&m1),
            "seed {seed}: MANIFEST-1 must be durable after reopen"
        );
        assert_no_orphans(&disk, "after initial manifest recovery");
        store
            .commit(&put_batch("k1", "val1"), Lsn(1))
            .expect("commit after recovery");
        drop(store);

        disk.crash();
        let reopened = open_runs(&disk, &cfg);
        assert_eq!(reopened.damage(), None, "seed {seed}: damaged after crash");
        assert_eq!(reopened.checkpoint(), Lsn(1));
        assert_eq!(
            reopened.get(b"k1").expect("get k1").as_deref(),
            Some(b"val1".as_slice())
        );
        assert_no_orphans(&disk, "after initial manifest crash");
        if saw_dropped_initial {
            break;
        }
    }
    assert!(
        saw_dropped_initial,
        "no seed dropped MANIFEST-1 from durable directory names"
    );

    // 2. Flush installing MANIFEST-2 fails dir.sync() -> process-only restart (keeping
    //    page cache) must re-persist MANIFEST-2 before removing MANIFEST-1, and a second
    //    failed dir.sync() during reopen must leave both MANIFEST-1 and the doubt mark intact.
    let mut saw_single_fail_dropped = false;
    let mut saw_double_fail_dropped = false;
    for seed in 1u64..=128 {
        let disk = SimDisk::new(seed, SimClock::new(200));
        let mut store = open_runs(&disk, &cfg);
        let faults = Faults {
            dir_sync_fail: (1, 2),
            ..disk.faults()
        };
        disk.set_faults(faults);
        let _ = store.commit(&put_batch("k1", "val1"), Lsn(1));
        for _ in 0..8 {
            if disk.dir(DIR).exists(&m2).expect("exists m2") {
                break;
            }
            if store.step().is_err() {
                break;
            }
        }
        let dir = disk.dir(DIR);
        if !(dir.exists(&m2).expect("exists m2") && dir.exists(&m2_mark).expect("exists m2 mark")) {
            continue;
        }
        assert!(
            dir.exists(&m1).expect("exists m1"),
            "seed {seed}: MANIFEST-1 removed while MANIFEST-2 was in doubt"
        );
        assert_eq!(
            store.damage(),
            None,
            "seed {seed}: flush error marked damage"
        );
        let was_dropped = !disk.durable_names(DIR).contains(&m2);

        disk.set_faults(Faults::default());
        drop(store);

        if was_dropped && saw_single_fail_dropped && !saw_double_fail_dropped {
            disk.fail_next_dir_syncs_in(DIR, 1);
            let err = DiskViewStore::open_runs_with_clock(
                disk.dir(DIR),
                cfg.clone(),
                Arc::new(disk.clock()),
            )
            .err()
            .expect("reopen fails when manifest re-sync fails");
            assert!(matches!(err, StoreError::Io(_)), "seed {seed}: {err:?}");
            assert!(
                dir.exists(&m1).expect("m1 kept"),
                "seed {seed}: MANIFEST-1 removed after failed reopen re-sync"
            );
            assert!(
                dir.exists(&m2_mark).expect("m2 mark kept"),
                "seed {seed}: doubt mark removed after failed reopen re-sync"
            );
            disk.fail_next_dir_syncs_in(DIR, 0);
            disk.crash();
            let reopened = open_runs(&disk, &cfg);
            assert_eq!(reopened.damage(), None, "seed {seed}: double-fail damaged");
            assert_eq!(reopened.checkpoint(), Lsn(1));
            assert_eq!(
                reopened.get(b"k1").expect("get k1").as_deref(),
                Some(b"val1".as_slice())
            );
            assert_no_orphans(&disk, "after double dir sync failure and crash");
            saw_double_fail_dropped = true;
        } else {
            let reopened = open_runs(&disk, &cfg);
            assert_eq!(reopened.damage(), None, "seed {seed}: reopen damaged");
            assert!(
                disk.durable_names(DIR).contains(&m2),
                "seed {seed}: MANIFEST-2 must be durable after reopen"
            );
            assert_no_orphans(&disk, "after process-only restart");
            drop(reopened);

            disk.crash();
            let after_crash = open_runs(&disk, &cfg);
            assert_eq!(
                after_crash.damage(),
                None,
                "seed {seed}: damaged after restart then machine crash"
            );
            assert_eq!(after_crash.checkpoint(), Lsn(1));
            assert_eq!(
                after_crash.get(b"k1").expect("get k1").as_deref(),
                Some(b"val1".as_slice())
            );
            assert_no_orphans(&disk, "after restart then machine crash");
            if was_dropped {
                saw_single_fail_dropped = true;
            }
        }
        if saw_single_fail_dropped && saw_double_fail_dropped {
            break;
        }
    }
    assert!(
        saw_single_fail_dropped,
        "no seed dropped MANIFEST-2 from durable directory names"
    );
    assert!(
        saw_double_fail_dropped,
        "no seed exercised double dir sync failure with dropped MANIFEST-2"
    );

    // 3. Orphan `.unsynced` mark left after a crash that dropped MANIFEST-2 is swept cleanly.
    let disk3 = SimDisk::new(999, SimClock::new(300));
    let store3 = open_runs(&disk3, &cfg);
    drop(store3);
    drop(disk3.dir(DIR).create(&m2_mark).expect("create orphan mark"));
    disk3.dir(DIR).sync().expect("sync orphan mark");
    let reopened3 = open_runs(&disk3, &cfg);
    assert_eq!(reopened3.damage(), None);
    assert_no_orphans(&disk3, "after sweeping orphan doubt mark");
}

#[test]
fn max_value_bytes_is_bounded_by_single_block_run_limit_and_largest_value_flushes_and_reopens() {
    let unit = 4096usize;
    let max_key = 4096usize;
    // 65535 * 4096 - (32 block header + 6 entry header + 2 offset slot) - max_key_bytes
    let ceiling = 65535 * unit - 40 - max_key;

    let disk = SimDisk::new(33101, SimClock::new(0));
    let over_cfg = DiskViewConfig {
        max_key_bytes: max_key,
        max_value_bytes: ceiling + 1,
        max_batch_bytes: 320 << 20,
        journal_segment_bytes: 384 << 20,
        ..DiskViewConfig::default()
    };
    let err = match DiskViewStore::open_runs(disk.dir(DIR), over_cfg.clone()) {
        Ok(_) => panic!("open_runs with max_value_bytes above single-block ceiling must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, StoreError::Invalid(_)),
        "expected StoreError::Invalid, got {err:?}"
    );
    assert!(
        disk.dir(DIR).list().expect("list").is_empty(),
        "failed open on empty directory must leave no files"
    );

    let ok_cfg = DiskViewConfig {
        max_value_bytes: ceiling,
        // Small table_bytes so the commit freezes immediately and flushes to a run.
        table_bytes: 1 << 20,
        ..over_cfg.clone()
    };
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), ok_cfg.clone()).expect("open ceiling");
    drop(store);

    // Reopening an existing 4 KiB-unit view with max_value_bytes = ceiling + 1 is also refused.
    let reopen_over = match DiskViewStore::open_runs(disk.dir(DIR), over_cfg) {
        Ok(_) => panic!("reopen with max_value_bytes above manifest unit ceiling must fail"),
        Err(e) => e,
    };
    assert!(matches!(reopen_over, StoreError::Invalid(_)));
    assert!(!disk.dir(DIR).exists("DAMAGE").expect("exists"));

    store = DiskViewStore::open_runs(disk.dir(DIR), ok_cfg.clone()).expect("reopen ceiling");
    let key = vec![b'k'; max_key];
    let mut val = vec![0x5au8; ceiling];
    val[0] = 0x11;
    val[ceiling / 2] = 0x22;
    val[ceiling - 1] = 0x33;

    let mut batch = ViewBatch::new();
    batch.put(key.clone(), val.clone());
    store
        .commit(&batch, Lsn(1))
        .expect("commit largest accepted value");
    while store.stats().owed_bytes > 0 || store.stats().frozen_bytes > 0 {
        store.step().expect("step flush");
    }
    assert!(!store.is_failed());
    assert_eq!(store.damage(), None);
    assert!(
        store.stats().installs >= 1,
        "table must have flushed to a run"
    );
    assert_eq!(
        store.get(&key).expect("get before reopen"),
        Some(val.clone())
    );
    drop(store);

    let mut reopened = DiskViewStore::open_runs(disk.dir(DIR), ok_cfg).expect("reopen after flush");
    assert!(!reopened.is_failed());
    assert_eq!(reopened.damage(), None);
    reopened.step().expect("step after reopen");
    assert!(!reopened.is_failed());
    let got = reopened
        .get(&key)
        .expect("get after reopen")
        .expect("value present");
    assert_eq!(got.len(), val.len());
    assert!(got == val, "reopened value mismatch");
}
