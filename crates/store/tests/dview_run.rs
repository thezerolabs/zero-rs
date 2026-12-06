//! Tests for sorted run files, block encodings, per-run Bloom filters, and
//! empty-creation non-reuse guarantees.

use std::io;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_store::dview::block::{
    BLOCK_HEADER_BYTES, BlockHeader, BlockKind, DELETE_MARKER, DataBlock, DataBlockBuilder,
    FilterBlock, IndexBlock, IndexBlockBuilder, TopEntry, TopIndexBlock, shortest_separator,
};
use zero_rs_store::dview::filter::{
    BloomFilter, DEFAULT_FILTER_BITS, DEFAULT_FILTER_PROBES, key_hash, probes_for_bits,
};
use zero_rs_store::dview::run::{
    RUN_HEADER_BYTES, RUN_HEADER_SEALED_BYTES, RunConfig, RunError, RunHeader, RunMeta, RunReader,
    RunWriter, next_run_number, parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name,
    unit_for_dir,
};
use zr_base::{Rng, crc32c};
use zr_core::{Lsn, StoreError};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};

const DIR: &str = "runs";
const UNIT: usize = 4096;
const TEST_KEY: [u8; 16] = *b"0123456789abcdef";

type Mutator<'a> = Box<dyn Fn(&mut [u8]) + 'a>;
type HeaderCase<'a> = (&'static str, bool, bool, Mutator<'a>);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Create(String),
    Write(String, u64, usize),
    Read(String, u64, usize),
    Sync(String),
    Rename(String, String),
    DirSync,
    Prepare(String, u64),
    SetLen(String, u64),
}

#[derive(Default)]
struct TraceState {
    ops: Mutex<Vec<Op>>,
    bytes_written: AtomicU64,
    bytes_read: AtomicU64,
    prepare_calls: AtomicU64,
    set_len_calls: AtomicU64,
}

impl TraceState {
    fn record(&self, op: Op) {
        self.ops.lock().expect("lock").push(op);
    }

    fn ops(&self) -> Vec<Op> {
        self.ops.lock().expect("lock").clone()
    }

    fn reset_reads(&self) {
        self.bytes_read.store(0, Ordering::SeqCst);
        self.ops.lock().expect("lock").clear();
    }
}

struct TracingDir {
    inner: Arc<dyn Dir>,
    state: Arc<TraceState>,
}

impl TracingDir {
    fn new(inner: Arc<dyn Dir>) -> (Arc<Self>, Arc<TraceState>) {
        let state = Arc::new(TraceState::default());
        (
            Arc::new(Self {
                inner,
                state: Arc::clone(&state),
            }),
            state,
        )
    }

    fn wrap_file(&self, name: &str, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(TracingFile {
            name: name.to_string(),
            inner,
            state: Arc::clone(&self.state),
        })
    }
}

impl Dir for TracingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.wrap_file(name, self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.state.record(Op::Create(name.to_string()));
        Ok(self.wrap_file(name, self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.state
            .record(Op::Rename(from.to_string(), to.to_string()));
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.state.record(Op::DirSync);
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(Self {
            inner: self.inner.subdir(name)?,
            state: Arc::clone(&self.state),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.state.prepare_calls.fetch_add(1, Ordering::SeqCst);
        self.state.record(Op::Prepare(name.to_string(), len));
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

struct TracingFile {
    name: String,
    inner: Box<dyn File>,
    state: Arc<TraceState>,
}

impl File for TracingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        self.state.bytes_read.fetch_add(n as u64, Ordering::SeqCst);
        self.state.record(Op::Read(self.name.clone(), offset, n));
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.state
            .bytes_written
            .fetch_add(data.len() as u64, Ordering::SeqCst);
        self.state
            .record(Op::Write(self.name.clone(), offset, data.len()));
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.state.record(Op::Sync(self.name.clone()));
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.state.set_len_calls.fetch_add(1, Ordering::SeqCst);
        self.state.record(Op::SetLen(self.name.clone(), len));
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.state
            .bytes_written
            .fetch_add(buf.len() as u64, Ordering::SeqCst);
        self.state
            .record(Op::Write(self.name.clone(), offset, buf.len()));
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

fn small_config(filter_bits: u32) -> RunConfig {
    RunConfig {
        unit_bytes: UNIT,
        block_bytes: UNIT,
        run_bytes: 16 << 10,
        filter_bits,
        filter_key: TEST_KEY,
        write_buffer_bytes: UNIT,
    }
}

fn reseal_block_crc(raw: &mut [u8]) {
    let used = u32::from_le_bytes(raw[8..12].try_into().expect("4 bytes")) as usize;
    if used >= BLOCK_HEADER_BYTES && used <= raw.len() {
        let crc = BlockHeader::compute_crc(raw, used);
        raw[28..32].copy_from_slice(&crc.to_le_bytes());
    }
}

fn reseal_run_header_crc(raw: &mut [u8]) {
    let crc = crc32c(&raw[..RUN_HEADER_SEALED_BYTES]);
    raw[RUN_HEADER_SEALED_BYTES..RUN_HEADER_BYTES].copy_from_slice(&crc.to_le_bytes());
}

fn assert_corrupt<T>(res: Result<T, RunError>, label: &str) {
    match res {
        Err(err @ RunError::Corrupt(_)) => {
            let store_err: StoreError = err.into();
            assert!(
                matches!(store_err, StoreError::Corrupt(_)),
                "{label}: expected StoreError::Corrupt, got {store_err:?}"
            );
        }
        Err(other) => panic!("{label}: expected RunError::Corrupt, got Err({other:?})"),
        Ok(_) => panic!("{label}: expected RunError::Corrupt, got Ok(..)"),
    }
}

fn write_run_entries(
    dir: Arc<dyn Dir>,
    run: u64,
    first_lsn: Lsn,
    last_lsn: Lsn,
    config: RunConfig,
    entries: &[(Vec<u8>, Option<Vec<u8>>)],
) -> RunMeta {
    let mut writer = RunWriter::create(dir, run, first_lsn, last_lsn, config).expect("create run");
    for (k, v) in entries {
        writer.push(k, v.as_deref()).expect("push entry");
    }
    writer.finish().expect("finish run")
}

fn collect_all(reader: &RunReader) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut iter = reader.iter();
    let mut out = Vec::new();
    while let Some((k, v)) = iter.next_entry().expect("next_entry") {
        out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
    }
    out
}

fn collect_range(
    reader: &RunReader,
    from: Bound<&[u8]>,
    to: Bound<&[u8]>,
) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut iter = reader.range(from, to);
    let mut out = Vec::new();
    while let Some((k, v)) = iter.next_entry().expect("next_entry") {
        out.push((k.to_vec(), v.map(<[u8]>::to_vec)));
    }
    out
}

fn overwrite_run_bytes(dir: &dyn Dir, run: u64, bytes: &[u8]) {
    let name = run_file_name(run);
    let mut f = dir.open(&name).expect("open run");
    f.set_len(bytes.len() as u64).expect("set_len");
    if !bytes.is_empty() {
        f.write_at(0, bytes).expect("write_at");
    }
    f.sync().expect("sync");
}

fn read_run_bytes(dir: &dyn Dir, run: u64) -> Vec<u8> {
    let name = run_file_name(run);
    let f = dir.open(&name).expect("open run");
    let len = f.len().expect("len") as usize;
    let mut out = vec![0u8; len];
    let n = f.read_at(0, &mut out).expect("read_at");
    assert_eq!(n, len);
    out
}

fn sample_data_block(run: u64, unit: u32) -> Vec<u8> {
    let mut builder = DataBlockBuilder::new(UNIT, UNIT);
    builder.push(b"", Some(b"empty-key")).expect("push");
    builder.push(b"alpha", Some(b"")).expect("push");
    builder.push(b"beta", None).expect("push");
    builder.push(b"gamma", Some(b"value-gamma")).expect("push");
    let mut raw = Vec::new();
    let units = builder.finish(run, unit, &mut raw).expect("finish");
    assert_eq!(units, 1);
    raw
}

fn sample_filter_block(run: u64, unit: u32) -> Vec<u8> {
    let keys: &[&[u8]] = &[b"alpha", b"beta", b"gamma"];
    let filter = BloomFilter::build(keys, &TEST_KEY, DEFAULT_FILTER_BITS).expect("build filter");
    let mut raw = Vec::new();
    let units = FilterBlock::encode(&filter, run, unit, UNIT, &mut raw).expect("encode filter");
    assert_eq!(units, 1);
    raw
}

fn sample_index_block(run: u64, unit: u32) -> Vec<u8> {
    let mut builder = IndexBlockBuilder::new(UNIT, UNIT);
    builder.push(b"alpha", 1, 2).expect("push");
    builder.push(b"m", 3, 1).expect("push");
    builder.push(b"z", 4, 3).expect("push");
    let mut raw = Vec::new();
    let units = builder.finish(run, unit, &mut raw).expect("finish");
    assert_eq!(units, 1);
    raw
}

fn sample_top_index_block(run: u64, unit: u32) -> Vec<u8> {
    let entries = [
        TopEntry {
            first_key: b"alpha",
            index_unit: 12,
            index_units: 1,
            filter_unit: 10,
            filter_units: 1,
        },
        TopEntry {
            first_key: b"mu",
            index_unit: 13,
            index_units: 2,
            filter_unit: 11,
            filter_units: 1,
        },
    ];
    let mut raw = Vec::new();
    let units = TopIndexBlock::encode(&entries, b"zeta", run, unit, UNIT, &mut raw)
        .expect("encode top index");
    assert_eq!(units, 1);
    raw
}

#[test]
fn shortest_separator_is_minimal_and_strictly_ordered() {
    let cases: &[(&[u8], &[u8], &[u8])] = &[
        (b"", b"\x00", b"\x00"),
        (b"apple", b"banana", b"b"),
        (b"abz", b"aca", b"ac"),
        (b"ab\xff", b"ac", b"ac"),
        (b"ab", b"ab\x00xyz", b"ab\x00"),
        (b"\x00\xff", b"\x01\x00\x00", b"\x01"),
    ];
    for &(prev, next, expected) in cases {
        let sep = shortest_separator(prev, next);
        assert_eq!(sep, expected);
        assert!(prev < sep && sep <= next);
    }

    let mut rng = Rng::new(77);
    for _ in 0..500 {
        let len_a = rng.below(24) as usize;
        let len_b = rng.below(24) as usize;
        let mut a = vec![0u8; len_a];
        let mut b = vec![0u8; len_b];
        rng.fill(&mut a);
        rng.fill(&mut b);
        if a == b {
            continue;
        }
        let (lo, hi) = if a < b { (&a, &b) } else { (&b, &a) };
        let sep = shortest_separator(lo, hi);
        assert!(lo.as_slice() < sep && sep <= hi.as_slice());
        // No prefix shorter than `sep` can separate `lo` and `hi`.
        for prefix_len in 0..sep.len() {
            let candidate = &hi[..prefix_len];
            assert!(candidate <= lo.as_slice());
        }
    }
}

#[test]
fn data_block_round_trip_and_oversized_entry() {
    let raw = sample_data_block(7, 3);
    let block = DataBlock::decode(raw, 7, 3, UNIT).expect("decode data block");
    assert_eq!(block.len(), 4);
    assert!(!block.is_empty());
    assert_eq!(block.first_key(), b"");
    assert_eq!(block.last_key(), b"gamma");
    assert_eq!(block.get(b""), Some(Some(&b"empty-key"[..])));
    assert_eq!(block.get(b"alpha"), Some(Some(&b""[..])));
    assert_eq!(block.get(b"beta"), Some(None));
    assert_eq!(block.get(b"gamma"), Some(Some(&b"value-gamma"[..])));
    assert_eq!(block.get(b"a"), None);
    assert_eq!(block.get(b"delta"), None);
    assert_eq!(block.get(b"zzz"), None);
    assert_eq!(block.lower_bound(b""), 0);
    assert_eq!(block.lower_bound(b"a"), 1);
    assert_eq!(block.lower_bound(b"beta"), 2);
    assert_eq!(block.lower_bound(b"delta"), 3);
    assert_eq!(block.lower_bound(b"zzz"), 4);

    // Oversized single entry gets its own multi-unit block.
    let big_key = vec![b'k'; 4096];
    let big_val = vec![b'v'; 20_000];
    let mut builder = DataBlockBuilder::new(16 << 10, UNIT);
    assert!(builder.would_fit(big_key.len(), Some(big_val.len())));
    builder.push(&big_key, Some(&big_val)).expect("push big");
    assert!(!builder.would_fit(1, Some(1)));
    let mut big_raw = Vec::new();
    let units = builder.finish(9, 1, &mut big_raw).expect("finish big");
    assert_eq!(units, 6);
    assert_eq!(big_raw.len(), 6 * UNIT);
    let decoded = DataBlock::decode(big_raw, 9, 1, UNIT).expect("decode big");
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded.get(&big_key), Some(Some(big_val.as_slice())));

    // Exact maximum 4 KiB key + 16 MiB value occupies 4,098 units of 4 KiB.
    let max_used = BLOCK_HEADER_BYTES + 6 + 4096 + (16 << 20) + 2;
    assert_eq!(max_used.div_ceil(UNIT), 4098);
}

#[test]
fn every_block_header_field_mutated_gives_corrupt_for_all_kinds() {
    let run = 42u64;
    let unit = 15u32;

    let decode_kind = |kind: BlockKind, buf: Vec<u8>, r: u64, u: u32| -> Result<(), StoreError> {
        match kind {
            BlockKind::Data => DataBlock::decode(buf, r, u, UNIT).map(|_| ()),
            BlockKind::Filter => FilterBlock::decode(buf, r, u, UNIT).map(|_| ()),
            BlockKind::Index => IndexBlock::decode(buf, r, u, UNIT).map(|_| ()),
            BlockKind::Top => TopIndexBlock::decode(buf, r, u, UNIT).map(|_| ()),
        }
        .map_err(StoreError::from)
    };

    let samples = [
        (BlockKind::Data, sample_data_block(run, unit)),
        (BlockKind::Filter, sample_filter_block(run, unit)),
        (BlockKind::Index, sample_index_block(run, unit)),
        (BlockKind::Top, sample_top_index_block(run, unit)),
    ];

    for (kind, base) in samples {
        assert!(decode_kind(kind, base.clone(), run, unit).is_ok());

        // Block read from the wrong run or wrong unit fails as Corrupt.
        for (wrong_run, wrong_unit, label) in [
            (run + 1, unit, "wrong run"),
            (0, unit, "zero expected run"),
            (run, unit + 1, "wrong unit"),
            (run, 0, "zero expected unit"),
        ] {
            let err = decode_kind(kind, base.clone(), wrong_run, wrong_unit)
                .expect_err(&format!("{kind:?} {label}"));
            assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
        }

        // Wrong expected kind fails as Corrupt.
        let other_kind = match kind {
            BlockKind::Data => BlockKind::Index,
            BlockKind::Filter => BlockKind::Data,
            BlockKind::Index => BlockKind::Top,
            BlockKind::Top => BlockKind::Filter,
        };
        assert!(matches!(
            decode_kind(other_kind, base.clone(), run, unit),
            Err(StoreError::Corrupt(_))
        ));

        // Raw mutation of every single byte in the 32-byte header gives Corrupt.
        for byte_idx in 0..BLOCK_HEADER_BYTES {
            let mut mutated = base.clone();
            mutated[byte_idx] ^= 0x01;
            let err = decode_kind(kind, mutated, run, unit)
                .expect_err(&format!("{kind:?} raw header byte {byte_idx}"));
            assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
        }

        // Mutation of every header field WITH recomputed CRC still gives Corrupt.
        let fields: &[(&str, Mutator<'_>)] = &[
            ("magic", Box::new(|b| b[0] ^= 0x01)),
            ("kind invalid", Box::new(|b| b[4] = 99)),
            ("kind zero", Box::new(|b| b[4] = 0)),
            ("kind swapped", Box::new(|b| b[4] = other_kind.byte())),
            ("flags", Box::new(|b| b[5] = 1)),
            (
                "entries +1",
                Box::new(|b| {
                    let e = u16::from_le_bytes([b[6], b[7]]).wrapping_add(1);
                    b[6..8].copy_from_slice(&e.to_le_bytes());
                }),
            ),
            (
                "entries -1",
                Box::new(|b| {
                    let e = u16::from_le_bytes([b[6], b[7]]).wrapping_sub(1);
                    b[6..8].copy_from_slice(&e.to_le_bytes());
                }),
            ),
            (
                "used below header",
                Box::new(|b| b[8..12].copy_from_slice(&16u32.to_le_bytes())),
            ),
            (
                "used -1",
                Box::new(|b| {
                    let u = u32::from_le_bytes(b[8..12].try_into().unwrap()) - 1;
                    b[8..12].copy_from_slice(&u.to_le_bytes());
                }),
            ),
            (
                "used +1",
                Box::new(|b| {
                    let u = u32::from_le_bytes(b[8..12].try_into().unwrap()) + 1;
                    b[8..12].copy_from_slice(&u.to_le_bytes());
                }),
            ),
            (
                "used past len",
                Box::new(|b| {
                    let u = (UNIT as u32) + 1;
                    b[8..12].copy_from_slice(&u.to_le_bytes());
                }),
            ),
            (
                "run zero",
                Box::new(|b| b[12..20].copy_from_slice(&0u64.to_le_bytes())),
            ),
            (
                "run +1",
                Box::new(|b| b[12..20].copy_from_slice(&(run + 1).to_le_bytes())),
            ),
            (
                "unit zero",
                Box::new(|b| b[20..24].copy_from_slice(&0u32.to_le_bytes())),
            ),
            (
                "unit +1",
                Box::new(|b| b[20..24].copy_from_slice(&(unit + 1).to_le_bytes())),
            ),
            (
                "reserved",
                Box::new(|b| b[24..28].copy_from_slice(&1u32.to_le_bytes())),
            ),
        ];
        for (name, mutate) in fields {
            let mut mutated = base.clone();
            mutate(&mut mutated);
            reseal_block_crc(&mut mutated);
            let err = decode_kind(kind, mutated, run, unit)
                .expect_err(&format!("{kind:?} resealed {name}"));
            assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
        }

        // Trailing zero padding tampered after `used` gives Corrupt.
        let mut bad_pad = base.clone();
        bad_pad[UNIT - 1] = 0x80;
        assert!(matches!(
            decode_kind(kind, bad_pad, run, unit),
            Err(StoreError::Corrupt(_))
        ));

        // Extra zero unit beyond `ceil(used / unit)` gives Corrupt.
        let mut extra_unit = base.clone();
        extra_unit.resize(UNIT * 2, 0);
        assert!(matches!(
            decode_kind(kind, extra_unit, run, unit),
            Err(StoreError::Corrupt(_))
        ));

        // Empty, truncated, and unaligned buffers give Corrupt.
        for bad in [vec![], vec![0u8; 16], base[..UNIT - 1].to_vec()] {
            assert!(matches!(
                decode_kind(kind, bad, run, unit),
                Err(StoreError::Corrupt(_))
            ));
        }
    }
}

#[test]
fn block_body_structural_mutations_give_corrupt() {
    let run = 5;
    let unit = 1;

    // Data block: duplicate key and unsorted keys (with resealed CRC).
    let mut dup = vec![0u8; UNIT];
    let mut b = DataBlockBuilder::new(UNIT, UNIT);
    b.push(b"aa", Some(b"1")).unwrap();
    b.push(b"ab", Some(b"2")).unwrap();
    let mut raw = Vec::new();
    b.finish(run, unit, &mut raw).unwrap();
    dup.copy_from_slice(&raw);
    // Second entry starts at 32 + 6 + 2 + 1 = 41; its key is at 47..49 ("ab" -> "aa").
    dup[48] = b'a';
    reseal_block_crc(&mut dup);
    assert!(DataBlock::decode(dup, run, unit, UNIT).is_err());

    // Data block: descending key ("ab" -> "a\0").
    let mut desc = raw.clone();
    desc[48] = 0;
    reseal_block_crc(&mut desc);
    assert!(DataBlock::decode(desc, run, unit, UNIT).is_err());

    // Data block: corrupted offset table entry.
    let used = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut bad_off = raw.clone();
    bad_off[used - 2..used].copy_from_slice(&40u16.to_le_bytes());
    reseal_block_crc(&mut bad_off);
    assert!(DataBlock::decode(bad_off, run, unit, UNIT).is_err());

    // Data block: truncated vlen inside entry.
    let mut bad_vlen = raw.clone();
    bad_vlen[34..38].copy_from_slice(&(DELETE_MARKER - 1).to_le_bytes());
    reseal_block_crc(&mut bad_vlen);
    assert!(DataBlock::decode(bad_vlen, run, unit, UNIT).is_err());

    // Filter block payload mutations (with resealed CRC).
    let fbase = sample_filter_block(run, unit);
    for (label, mutate) in [
        (
            "probes 0",
            Box::new(|b: &mut [u8]| b[32] = 0) as Box<dyn Fn(&mut [u8])>,
        ),
        ("probes 31", Box::new(|b| b[32] = 31)),
        ("reserved byte 1", Box::new(|b| b[33] = 1)),
        ("reserved byte 2", Box::new(|b| b[34] = 1)),
        ("reserved byte 3", Box::new(|b| b[35] = 1)),
        (
            "bit_len 0",
            Box::new(|b| b[36..40].copy_from_slice(&0u32.to_le_bytes())),
        ),
        (
            "bit_len 56",
            Box::new(|b| b[36..40].copy_from_slice(&56u32.to_le_bytes())),
        ),
        (
            "bit_len unaligned",
            Box::new(|b| b[36..40].copy_from_slice(&65u32.to_le_bytes())),
        ),
        (
            "bit_len mismatch",
            Box::new(|b| b[36..40].copy_from_slice(&128u32.to_le_bytes())),
        ),
    ] {
        let mut m = fbase.clone();
        mutate(&mut m);
        reseal_block_crc(&mut m);
        assert!(FilterBlock::decode(m, run, unit, UNIT).is_err(), "{label}");
    }

    // Index block payload mutations (with resealed CRC).
    let ibase = sample_index_block(run, unit);
    for (label, mutate) in [
        (
            "data_unit 0",
            Box::new(|b: &mut [u8]| b[34..38].copy_from_slice(&0u32.to_le_bytes()))
                as Box<dyn Fn(&mut [u8])>,
        ),
        (
            "data_units 0",
            Box::new(|b| b[38..40].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "data_unit gap",
            Box::new(|b| b[38..40].copy_from_slice(&3u16.to_le_bytes())),
        ),
        (
            "data_unit overflow",
            Box::new(|b| b[34..38].copy_from_slice(&u32::MAX.to_le_bytes())),
        ),
        (
            "unsorted key",
            Box::new(|b| {
                // Entry 1 starts at 32 + 8 + 5 = 45; key 'm' at 53 -> 'a'.
                b[53] = b'a';
            }),
        ),
        (
            "bad klen",
            Box::new(|b| b[32..34].copy_from_slice(&6u16.to_le_bytes())),
        ),
    ] {
        let mut m = ibase.clone();
        mutate(&mut m);
        reseal_block_crc(&mut m);
        assert!(IndexBlock::decode(m, run, unit, UNIT).is_err(), "{label}");
    }

    // Top index block payload mutations (with resealed CRC).
    let tbase = sample_top_index_block(run, 15);
    // Offset 32: last_klen = 4, 34..38: "zeta", entry 0 starts at 38 (klen=5, idx_u=12, idx_n=1, flt_u=10, flt_n=1, "alpha").
    for (label, mutate) in [
        (
            "index_unit 1",
            Box::new(|b: &mut [u8]| b[40..44].copy_from_slice(&1u32.to_le_bytes()))
                as Box<dyn Fn(&mut [u8])>,
        ),
        (
            "index_units 0",
            Box::new(|b| b[44..46].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "index non-contiguous",
            Box::new(|b| b[44..46].copy_from_slice(&2u16.to_le_bytes())),
        ),
        (
            "filter half-zero",
            Box::new(|b| b[50..52].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "filter mixed",
            Box::new(|b| {
                b[46..50].copy_from_slice(&0u32.to_le_bytes());
                b[50..52].copy_from_slice(&0u16.to_le_bytes());
            }),
        ),
        (
            "filter gap before index",
            Box::new(|b| b[46..50].copy_from_slice(&9u32.to_le_bytes())),
        ),
        (
            "entry key past last_key",
            Box::new(|b| b[34..38].copy_from_slice(b"aaaa")),
        ),
        (
            "last_klen wrong",
            Box::new(|b| b[32..34].copy_from_slice(&5u16.to_le_bytes())),
        ),
    ] {
        let mut m = tbase.clone();
        mutate(&mut m);
        reseal_block_crc(&mut m);
        assert!(TopIndexBlock::decode(m, run, 15, UNIT).is_err(), "{label}");
    }
}

#[test]
fn run_round_trip_small_and_multi_index_and_default_settings() {
    // 1. Small settings (4 KiB block), filtered and unfiltered, including empty key,
    //    empty value, and delete marks.
    for filter_bits in [0, DEFAULT_FILTER_BITS] {
        let disk = SimDisk::new(10 + u64::from(filter_bits), SimClock::new(0));
        let dir = disk.dir(DIR);
        let mut entries = vec![
            (vec![], Some(b"root".to_vec())),
            (b"k0000".to_vec(), Some(vec![])),
            (b"k0001".to_vec(), None),
        ];
        for i in 2..200u32 {
            let key = format!("k{i:04}-padding-key").into_bytes();
            let val = if i % 5 == 0 {
                None
            } else {
                Some(vec![(i % 251) as u8; 180])
            };
            entries.push((key, val));
        }
        let cfg = RunConfig {
            run_bytes: 512 << 10,
            ..small_config(filter_bits)
        };
        let meta = write_run_entries(Arc::clone(&dir), 1, Lsn(10), Lsn(50), cfg, &entries);
        assert_eq!(meta.header.run, 1);
        assert_eq!(meta.header.entries, entries.len() as u64);
        assert_eq!(meta.header.first_lsn, Lsn(10));
        assert_eq!(meta.header.last_lsn, Lsn(50));
        assert_eq!(meta.first_key, entries.first().unwrap().0);
        assert_eq!(meta.last_key, entries.last().unwrap().0);

        let reader = RunReader::open_expected(&*dir, &meta, UNIT).expect("open_expected");
        assert_eq!(reader.top_index().has_filters(), filter_bits > 0);
        reader.check(&TEST_KEY).expect("check");
        assert_eq!(collect_all(&reader), entries);

        for (k, v) in &entries {
            assert_eq!(reader.get(k, &TEST_KEY).expect("get"), Some(v.clone()));
        }
        for absent in [
            &b"\x00"[..],
            &b"k0000a"[..],
            &b"k0050-missing"[..],
            &b"zzzz"[..],
        ] {
            assert_eq!(reader.get(absent, &TEST_KEY).expect("get absent"), None);
        }

        // Range queries across every Bound combination.
        let lo = &entries[17].0;
        let hi = &entries[123].0;
        assert_eq!(
            collect_range(&reader, Bound::Included(lo), Bound::Excluded(hi)),
            entries[17..123]
        );
        assert_eq!(
            collect_range(&reader, Bound::Excluded(lo), Bound::Included(hi)),
            entries[18..=123]
        );
        assert_eq!(
            collect_range(&reader, Bound::Included(hi), Bound::Excluded(lo)),
            Vec::new()
        );
        assert_eq!(
            collect_range(
                &reader,
                Bound::Excluded(&entries.last().unwrap().0),
                Bound::Unbounded
            ),
            Vec::new()
        );
        assert_eq!(
            collect_range(&reader, Bound::Unbounded, Bound::Excluded(b"")),
            Vec::new()
        );
        // Seek into a gap between blocks.
        let gap_key = b"k0019-zzz";
        let expected_from_gap: Vec<_> = entries
            .iter()
            .filter(|(k, _)| k.as_slice() >= gap_key.as_slice())
            .cloned()
            .collect();
        assert_eq!(
            collect_range(&reader, Bound::Included(gap_key), Bound::Unbounded),
            expected_from_gap
        );
    }

    // 2. Multi-index-block run (verifies index block rollover and filter hash splitting!).
    {
        let disk = SimDisk::new(25, SimClock::new(0));
        let dir = disk.dir(DIR);
        // Shared 500-byte prefix forces long separators (~505 bytes), so a 4 KiB
        // index block holds ~7 data blocks; 60 data blocks create ~9 index & filter blocks!
        let prefix = vec![b'p'; 500];
        let mut entries = Vec::new();
        for i in 0..180u32 {
            let mut key = prefix.clone();
            key.extend_from_slice(format!("-{i:06}").as_bytes());
            let val = if i % 7 == 0 {
                None
            } else {
                Some(vec![(i & 0xff) as u8; 1400])
            };
            entries.push((key, val));
        }
        let cfg = RunConfig {
            unit_bytes: UNIT,
            block_bytes: UNIT,
            run_bytes: 8 << 20,
            filter_bits: DEFAULT_FILTER_BITS,
            filter_key: TEST_KEY,
            write_buffer_bytes: 16 << 10,
        };
        let meta = write_run_entries(Arc::clone(&dir), 3, Lsn(1), Lsn(99), cfg, &entries);
        let reader = RunReader::open_expected(&*dir, &meta, UNIT).expect("open multi-index");
        assert!(
            reader.top_index().len() >= 5,
            "expected multiple index blocks, got {}",
            reader.top_index().len()
        );
        reader.check(&TEST_KEY).expect("check multi-index");
        for (k, v) in &entries {
            assert_eq!(reader.get(k, &TEST_KEY).expect("get"), Some(v.clone()));
        }
        assert_eq!(collect_all(&reader), entries);
    }

    // 3. Default settings (unit 4 KiB, block 16 KiB, run 64 MiB, 10 bits/key).
    {
        let disk = SimDisk::new(30, SimClock::new(0));
        let dir = disk.dir(DIR);
        let cfg = RunConfig {
            filter_key: TEST_KEY,
            ..RunConfig::default()
        };
        let mut entries = Vec::with_capacity(3000);
        for i in 0..3000u32 {
            let key = format!("default-run-key-{i:016}").into_bytes();
            let val = if i % 11 == 0 {
                None
            } else {
                Some(vec![(i % 199) as u8; 200])
            };
            entries.push((key, val));
        }
        let meta = write_run_entries(Arc::clone(&dir), 1, Lsn(100), Lsn(400), cfg, &entries);
        let reader = RunReader::open_expected(&*dir, &meta, cfg.unit_bytes).expect("open default");
        reader.check(&TEST_KEY).expect("check default");
        assert_eq!(collect_all(&reader), entries);
        for idx in [0, 1, 67, 68, 69, 1500, 2998, 2999] {
            let (k, v) = &entries[idx];
            assert_eq!(reader.get(k, &TEST_KEY).expect("get"), Some(v.clone()));
        }
        assert_eq!(
            reader
                .get(b"default-run-key-9999999999999999", &TEST_KEY)
                .expect("absent"),
            None
        );
    }
}

#[test]
fn run_single_entry_oversized_entry_and_larger_write_unit() {
    for val in [Some(b"solo".to_vec()), None, Some(vec![b'x'; 128 << 10])] {
        let disk = SimDisk::new(31, SimClock::new(0));
        let dir = disk.dir(DIR);
        let entries = vec![(vec![b'a'; 1024], val)];
        let meta = write_run_entries(
            Arc::clone(&dir),
            1,
            Lsn(5),
            Lsn(5),
            small_config(DEFAULT_FILTER_BITS),
            &entries,
        );
        let reader = RunReader::open_expected(&*dir, &meta, UNIT).expect("open single");
        reader.check(&TEST_KEY).expect("check single");
        assert_eq!(collect_all(&reader), entries);
        assert_eq!(
            reader.get(&entries[0].0, &TEST_KEY).expect("get"),
            Some(entries[0].1.clone())
        );
    }

    // 8 KiB and 16 KiB device write units.
    for unit_bytes in [8192usize, 16_384usize] {
        let disk = SimDisk::new(32, SimClock::new(0));
        disk.set_write_unit(unit_bytes);
        let dir = disk.dir(DIR);
        assert_eq!(unit_for_dir(&*dir).expect("unit"), unit_bytes);
        let cfg = RunConfig {
            unit_bytes,
            block_bytes: unit_bytes * 2,
            run_bytes: 1 << 20,
            filter_bits: DEFAULT_FILTER_BITS,
            filter_key: TEST_KEY,
            write_buffer_bytes: unit_bytes * 4,
        };
        let entries: Vec<_> = (0..100u32)
            .map(|i| (format!("u{i:05}").into_bytes(), Some(vec![7u8; 300])))
            .collect();
        let meta = write_run_entries(Arc::clone(&dir), 1, Lsn(1), Lsn(2), cfg, &entries);
        let reader = RunReader::open_expected(&*dir, &meta, unit_bytes).expect("open");
        reader.check(&TEST_KEY).expect("check");
        assert_eq!(collect_all(&reader), entries);
    }
}

#[test]
fn run_multi_run_split_respects_run_bytes() {
    for (run_bytes, filter_bits) in [
        (16 << 10, 0),
        (24 << 10, DEFAULT_FILTER_BITS),
        (64 << 10, DEFAULT_FILTER_BITS),
    ] {
        let disk = SimDisk::new(40 + run_bytes, SimClock::new(0));
        let dir = disk.dir(DIR);
        let cfg = RunConfig {
            unit_bytes: UNIT,
            block_bytes: UNIT,
            run_bytes,
            filter_bits,
            filter_key: TEST_KEY,
            write_buffer_bytes: UNIT * 2,
        };
        let input: Vec<_> = (0..260u32)
            .map(|i| {
                (
                    format!("split-key-{i:06}").into_bytes(),
                    Some(vec![(i % 97) as u8; 200]),
                )
            })
            .collect();

        let mut next_run = 1u64;
        let mut metas = Vec::new();
        let mut writer =
            RunWriter::create(Arc::clone(&dir), next_run, Lsn(1), Lsn(10), cfg).unwrap();
        for (k, v) in &input {
            if !writer.has_room_for(k.len(), v.as_deref().map(<[u8]>::len)) {
                metas.push(writer.finish().expect("finish split run"));
                next_run += 1;
                writer =
                    RunWriter::create(Arc::clone(&dir), next_run, Lsn(1), Lsn(10), cfg).unwrap();
            }
            writer.push(k, v.as_deref()).expect("push");
        }
        metas.push(writer.finish().expect("finish last split run"));
        assert!(
            metas.len() >= 2,
            "expected multiple runs for run_bytes={run_bytes}"
        );

        let mut round_trip = Vec::new();
        for meta in &metas {
            let file_bytes = u64::from(meta.header.units) * UNIT as u64;
            assert!(
                file_bytes <= run_bytes,
                "run {} used {file_bytes} bytes > run_bytes {run_bytes}",
                meta.header.run
            );
            let reader = RunReader::open_expected(&*dir, meta, UNIT).expect("open split run");
            reader.check(&TEST_KEY).expect("check split run");
            round_trip.extend(collect_all(&reader));
        }
        assert_eq!(round_trip, input);
    }
}

#[test]
fn run_is_written_under_temp_name_synced_renamed_and_dir_synced() {
    let disk = SimDisk::new(50, SimClock::new(0));
    let (dir, trace) = TracingDir::new(disk.dir(DIR));
    let cfg = small_config(DEFAULT_FILTER_BITS);
    let entries: Vec<_> = (0..40u32)
        .map(|i| (format!("k{i:04}").into_bytes(), Some(vec![3u8; 150])))
        .collect();
    let run = 7u64;
    let tmp = run_tmp_name(run);
    let fin = run_file_name(run);

    let meta = write_run_entries(dir.clone(), run, Lsn(1), Lsn(2), cfg, &entries);
    assert!(dir.exists(&fin).unwrap());
    assert!(!dir.exists(&tmp).unwrap());

    let ops = trace.ops();
    assert_eq!(ops.first(), Some(&Op::Create(tmp.clone())));
    let rename_pos = ops
        .iter()
        .position(|op| *op == Op::Rename(tmp.clone(), fin.clone()))
        .expect("rename");
    let dir_sync_pos = ops
        .iter()
        .position(|op| *op == Op::DirSync)
        .expect("dir sync");
    assert!(dir_sync_pos > rename_pos, "dir sync must follow rename");

    // Unit 0 must be written after all other units, with a sync before and after it.
    let write_positions: Vec<(usize, u64, usize)> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| match op {
            Op::Write(name, off, len) => {
                assert_eq!(name, &tmp, "only temp name may be written");
                Some((i, *off, *len))
            }
            _ => None,
        })
        .collect();
    let (hdr_pos, hdr_off, hdr_len) = *write_positions.last().expect("writes");
    assert_eq!(hdr_off, 0, "header unit 0 must be written last");
    assert_eq!(hdr_len, UNIT);
    let prev_write_pos = write_positions[write_positions.len() - 2].0;
    assert!(
        ops[prev_write_pos..hdr_pos].contains(&Op::Sync(tmp.clone())),
        "body must be synced before writing unit 0"
    );
    assert!(
        ops[hdr_pos..rename_pos].contains(&Op::Sync(tmp.clone())),
        "header unit 0 must be synced before rename"
    );

    // Open reads only unit 0 and the top index block; an absent key rejected by
    // the filter reads only the filter block.
    trace.reset_reads();
    let reader = RunReader::open_expected(&*dir, &meta, UNIT).expect("open");
    let expected_open_read = (1 + u64::from(meta.header.top_units)) * UNIT as u64;
    assert_eq!(trace.bytes_read.load(Ordering::SeqCst), expected_open_read);

    // Pick an in-range key rejected by the filter.
    let mut skipped = false;
    for i in 0..100u32 {
        let probe = format!("k0005-miss-{i}").into_bytes();
        trace.reset_reads();
        assert_eq!(reader.get(&probe, &TEST_KEY).expect("get"), None);
        if trace.bytes_read.load(Ordering::SeqCst) == UNIT as u64 {
            skipped = true;
            break;
        }
    }
    assert!(
        skipped,
        "expected Bloom filter to skip index and data reads"
    );
}

#[test]
fn every_run_header_field_mutated_gives_corrupt() {
    let disk = SimDisk::new(60, SimClock::new(0));
    let dir = disk.dir(DIR);
    let cfg = RunConfig {
        run_bytes: 256 << 10,
        ..small_config(DEFAULT_FILTER_BITS)
    };
    let entries: Vec<_> = (0..50u32)
        .map(|i| {
            let v = if i % 4 == 0 {
                None
            } else {
                Some(vec![(i & 0xff) as u8; 120])
            };
            (format!("hdr-key-{i:04}").into_bytes(), v)
        })
        .collect();
    let run = 4u64;
    let meta = write_run_entries(Arc::clone(&dir), run, Lsn(10), Lsn(20), cfg, &entries);
    let base = read_run_bytes(&*dir, run);

    // 1. Raw mutation of every single byte in the 66-byte header fails open().
    for byte_idx in 0..RUN_HEADER_BYTES {
        let mut mutated = base.clone();
        mutated[byte_idx] ^= 0x01;
        overwrite_run_bytes(&*dir, run, &mutated);
        assert_corrupt(
            RunReader::open(&*dir, run, UNIT),
            &format!("raw header byte {byte_idx}"),
        );
    }

    // 2. Trailing zero padding byte in unit 0 fails open().
    let mut bad_pad = base.clone();
    bad_pad[UNIT - 1] = 1;
    overwrite_run_bytes(&*dir, run, &bad_pad);
    assert_corrupt(RunReader::open(&*dir, run, UNIT), "header padding");

    // 3. Every header field mutated WITH recomputed header CRC fails open/open_expected/check.
    let cases: &[HeaderCase<'_>] = &[
        ("magic", true, true, Box::new(|b| b[0] ^= 0x01)),
        (
            "version",
            true,
            true,
            Box::new(|b| b[4..8].copy_from_slice(&2u32.to_le_bytes())),
        ),
        (
            "run zero",
            true,
            true,
            Box::new(|b| b[8..16].copy_from_slice(&0u64.to_le_bytes())),
        ),
        (
            "run other",
            true,
            true,
            Box::new(|b| b[8..16].copy_from_slice(&(run + 1).to_le_bytes())),
        ),
        (
            "entries zero",
            true,
            true,
            Box::new(|b| b[16..24].copy_from_slice(&0u64.to_le_bytes())),
        ),
        (
            "entries one",
            true,
            true,
            Box::new(|b| b[16..24].copy_from_slice(&1u64.to_le_bytes())),
        ),
        (
            "entries +1",
            false,
            true,
            Box::new(|b| {
                let e = u64::from_le_bytes(b[16..24].try_into().unwrap()) + 1;
                b[16..24].copy_from_slice(&e.to_le_bytes());
            }),
        ),
        (
            "deletes > entries",
            true,
            true,
            Box::new(|b| {
                let e = u64::from_le_bytes(b[16..24].try_into().unwrap()) + 1;
                b[24..32].copy_from_slice(&e.to_le_bytes());
            }),
        ),
        (
            "deletes +1",
            false,
            true,
            Box::new(|b| {
                let d = u64::from_le_bytes(b[24..32].try_into().unwrap()) + 1;
                b[24..32].copy_from_slice(&d.to_le_bytes());
            }),
        ),
        (
            "units too small",
            true,
            true,
            Box::new(|b| b[32..36].copy_from_slice(&3u32.to_le_bytes())),
        ),
        (
            "units +1",
            true,
            true,
            Box::new(|b| {
                let u = u32::from_le_bytes(b[32..36].try_into().unwrap()) + 1;
                b[32..36].copy_from_slice(&u.to_le_bytes());
            }),
        ),
        (
            "top_unit -1",
            true,
            true,
            Box::new(|b| {
                let u = u32::from_le_bytes(b[36..40].try_into().unwrap()) - 1;
                b[36..40].copy_from_slice(&u.to_le_bytes());
            }),
        ),
        (
            "top_units 0",
            true,
            true,
            Box::new(|b| b[40..42].copy_from_slice(&0u16.to_le_bytes())),
        ),
        (
            "top_units +1",
            true,
            true,
            Box::new(|b| {
                let u = u16::from_le_bytes(b[40..42].try_into().unwrap()) + 1;
                b[40..42].copy_from_slice(&u.to_le_bytes());
            }),
        ),
        (
            "first_lsn > last_lsn",
            true,
            true,
            Box::new(|b| b[42..50].copy_from_slice(&21u64.to_le_bytes())),
        ),
        (
            "first_lsn shifted",
            false,
            false,
            Box::new(|b| b[42..50].copy_from_slice(&11u64.to_le_bytes())),
        ),
        (
            "last_lsn < first_lsn",
            true,
            true,
            Box::new(|b| b[50..58].copy_from_slice(&9u64.to_le_bytes())),
        ),
        (
            "last_lsn shifted",
            false,
            false,
            Box::new(|b| b[50..58].copy_from_slice(&21u64.to_le_bytes())),
        ),
        (
            "first_key_len",
            true,
            true,
            Box::new(|b| {
                let k = u16::from_le_bytes(b[58..60].try_into().unwrap()) + 1;
                b[58..60].copy_from_slice(&k.to_le_bytes());
            }),
        ),
        (
            "last_key_len",
            true,
            true,
            Box::new(|b| {
                let k = u16::from_le_bytes(b[60..62].try_into().unwrap()) + 1;
                b[60..62].copy_from_slice(&k.to_le_bytes());
            }),
        ),
    ];
    for (name, fails_open, fails_check, mutate) in cases {
        let mut mutated = base.clone();
        mutate(&mut mutated);
        reseal_run_header_crc(&mut mutated);
        overwrite_run_bytes(&*dir, run, &mutated);

        // Against the manifest entry (`open_expected`), EVERY mutation fails immediately.
        assert_corrupt(
            RunReader::open_expected(&*dir, &meta, UNIT),
            &format!("open_expected {name}"),
        );
        if *fails_open {
            assert_corrupt(RunReader::open(&*dir, run, UNIT), &format!("open {name}"));
        } else if *fails_check {
            let r = RunReader::open(&*dir, run, UNIT).expect("open before check");
            assert_corrupt(r.check(&TEST_KEY), &format!("check {name}"));
        }
    }

    // 4. Truncated and extended files fail open().
    for bad_len in [
        0,
        32,
        UNIT - 1,
        base.len() - UNIT,
        base.len() - 1,
        base.len() + UNIT,
    ] {
        let mut sized = base.clone();
        sized.resize(bad_len, 0);
        overwrite_run_bytes(&*dir, run, &sized);
        assert_corrupt(
            RunReader::open(&*dir, run, UNIT),
            &format!("file len {bad_len}"),
        );
    }

    // 5. Standalone RunHeader::decode rejects wrong buffer length and invalid unit.
    assert!(RunHeader::decode(&base[..UNIT - 1], Some(run), UNIT).is_err());
    assert!(RunHeader::decode(&base[..UNIT], Some(run), 4095).is_err());
}

#[test]
fn every_index_top_index_and_filter_field_mutated_in_run_gives_corrupt() {
    let disk = SimDisk::new(61, SimClock::new(0));
    let dir = disk.dir(DIR);
    let prefix = vec![b'q'; 400];
    let entries: Vec<_> = (0..90u32)
        .map(|i| {
            let mut k = prefix.clone();
            k.extend_from_slice(format!("-{i:04}").as_bytes());
            (k, Some(vec![(i & 0xff) as u8; 1200]))
        })
        .collect();
    let cfg = RunConfig {
        unit_bytes: UNIT,
        block_bytes: UNIT,
        run_bytes: 4 << 20,
        filter_bits: DEFAULT_FILTER_BITS,
        filter_key: TEST_KEY,
        write_buffer_bytes: UNIT * 2,
    };
    let run = 2u64;
    let meta = write_run_entries(Arc::clone(&dir), run, Lsn(1), Lsn(5), cfg, &entries);
    let base = read_run_bytes(&*dir, run);

    let clean = RunReader::open(&*dir, run, UNIT).expect("clean open");
    assert!(clean.top_index().len() >= 2);
    let te0 = clean.top_index().entry(0).unwrap();
    let top_off = meta.header.top_unit as usize * UNIT;
    let top_len = usize::from(meta.header.top_units) * UNIT;
    let idx_off = te0.index_unit as usize * UNIT;
    let idx_len = usize::from(te0.index_units) * UNIT;
    let flt_off = te0.filter_unit as usize * UNIT;
    let flt_len = usize::from(te0.filter_units) * UNIT;
    drop(clean);

    // Raw flip in every header byte of top index, index block 0, and filter block 0.
    for (region, off) in [("top", top_off), ("index", idx_off), ("filter", flt_off)] {
        for i in 0..BLOCK_HEADER_BYTES {
            let mut m = base.clone();
            m[off + i] ^= 0x01;
            overwrite_run_bytes(&*dir, run, &m);
            let res = RunReader::open(&*dir, run, UNIT).and_then(|r| r.check(&TEST_KEY));
            assert_corrupt(res, &format!("{region} raw header byte {i}"));
        }
    }

    // Resealed index block 0 with mutated first key (mismatches top index).
    {
        let mut m = base.clone();
        m[idx_off + BLOCK_HEADER_BYTES + 8] ^= 0x01;
        reseal_block_crc(&mut m[idx_off..idx_off + idx_len]);
        overwrite_run_bytes(&*dir, run, &m);
        let r = RunReader::open(&*dir, run, UNIT).expect("open");
        assert_corrupt(
            r.get(&entries[0].0, &TEST_KEY),
            "get mutated index first key",
        );
        assert_corrupt(r.check(&TEST_KEY), "check mutated index first key");
        assert_corrupt(r.iter().next_entry(), "iter mutated index first key");
    }

    // Resealed filter block 0 with all bitset bytes cleared (false negative caught by check!).
    {
        let mut m = base.clone();
        let used = u32::from_le_bytes(m[flt_off + 8..flt_off + 12].try_into().unwrap()) as usize;
        m[flt_off + BLOCK_HEADER_BYTES + 8..flt_off + used].fill(0);
        reseal_block_crc(&mut m[flt_off..flt_off + flt_len]);
        overwrite_run_bytes(&*dir, run, &m);
        let r = RunReader::open(&*dir, run, UNIT).expect("open");
        assert_corrupt(r.check(&TEST_KEY), "check cleared filter");
    }

    // Resealed index block 0 fields mutated one at a time inside the run file.
    type FnMutator = fn(&mut [u8]);
    let idx_mutations: &[(&str, FnMutator)] = &[
        ("klen +1", |b| {
            let k = u16::from_le_bytes([b[32], b[33]]) + 1;
            b[32..34].copy_from_slice(&k.to_le_bytes());
        }),
        ("data_unit +1", |b| {
            let u = u32::from_le_bytes(b[34..38].try_into().unwrap()) + 1;
            b[34..38].copy_from_slice(&u.to_le_bytes());
        }),
        ("data_units +1", |b| {
            let n = u16::from_le_bytes([b[38], b[39]]) + 1;
            b[38..40].copy_from_slice(&n.to_le_bytes());
        }),
        ("offset 0 shifted", |b| {
            let used = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
            let cnt = u16::from_le_bytes([b[6], b[7]]) as usize;
            let off_pos = used - cnt * 2;
            b[off_pos..off_pos + 2].copy_from_slice(&33u16.to_le_bytes());
        }),
    ];
    for &(label, mutate) in idx_mutations {
        let mut m = base.clone();
        mutate(&mut m[idx_off..idx_off + idx_len]);
        reseal_block_crc(&mut m[idx_off..idx_off + idx_len]);
        overwrite_run_bytes(&*dir, run, &m);
        let r = RunReader::open(&*dir, run, UNIT).expect("open");
        assert_corrupt(
            r.get(&entries[0].0, &TEST_KEY),
            &format!("get index {label}"),
        );
        assert_corrupt(r.check(&TEST_KEY), &format!("check index {label}"));
    }

    // Resealed top index with mutated last_key, last_klen, klen, index_unit, index_units,
    // filter_unit, filter_units, first_key, and offset inside the run file.
    {
        let mut m = base.clone();
        let last_klen =
            u16::from_le_bytes(m[top_off + 32..top_off + 34].try_into().unwrap()) as usize;
        // Bump the last byte of last_key strictly past "-0089" while keeping length equal.
        m[top_off + 34 + last_klen - 1] = b'z';
        reseal_block_crc(&mut m[top_off..top_off + top_len]);
        overwrite_run_bytes(&*dir, run, &m);
        assert_corrupt(
            RunReader::open_expected(&*dir, &meta, UNIT),
            "open_expected mutated top last_key",
        );
        let r = RunReader::open(&*dir, run, UNIT).expect("open");
        assert_corrupt(r.check(&TEST_KEY), "check mutated top last_key");
    }

    let top_entry0_off =
        34 + u16::from_le_bytes(base[top_off + 32..top_off + 34].try_into().unwrap()) as usize;
    let top_mutations: &[(&str, Mutator<'_>)] = &[
        (
            "last_klen +1",
            Box::new(|b| {
                let k = u16::from_le_bytes([b[32], b[33]]) + 1;
                b[32..34].copy_from_slice(&k.to_le_bytes());
            }),
        ),
        (
            "entry0 klen +1",
            Box::new(move |b| {
                let k = u16::from_le_bytes([b[top_entry0_off], b[top_entry0_off + 1]]) + 1;
                b[top_entry0_off..top_entry0_off + 2].copy_from_slice(&k.to_le_bytes());
            }),
        ),
        (
            "entry0 index_unit +1",
            Box::new(move |b| {
                let p = top_entry0_off + 2;
                let u = u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) + 1;
                b[p..p + 4].copy_from_slice(&u.to_le_bytes());
            }),
        ),
        (
            "entry0 index_units +1",
            Box::new(move |b| {
                let p = top_entry0_off + 6;
                let n = u16::from_le_bytes([b[p], b[p + 1]]) + 1;
                b[p..p + 2].copy_from_slice(&n.to_le_bytes());
            }),
        ),
        (
            "entry0 filter_unit +1",
            Box::new(move |b| {
                let p = top_entry0_off + 8;
                let u = u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) + 1;
                b[p..p + 4].copy_from_slice(&u.to_le_bytes());
            }),
        ),
        (
            "entry0 filter_units +1",
            Box::new(move |b| {
                let p = top_entry0_off + 12;
                let n = u16::from_le_bytes([b[p], b[p + 1]]) + 1;
                b[p..p + 2].copy_from_slice(&n.to_le_bytes());
            }),
        ),
        (
            "entry0 first_key byte",
            Box::new(move |b| {
                let p = top_entry0_off + 14;
                b[p] = b'a';
            }),
        ),
        (
            "offset 0 shifted",
            Box::new(|b| {
                let used = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
                let cnt = u16::from_le_bytes([b[6], b[7]]) as usize;
                let off_pos = used - cnt * 4;
                let off = u32::from_le_bytes(b[off_pos..off_pos + 4].try_into().unwrap()) + 1;
                b[off_pos..off_pos + 4].copy_from_slice(&off.to_le_bytes());
            }),
        ),
    ];
    for (label, mutate) in top_mutations {
        let mut m = base.clone();
        mutate(&mut m[top_off..top_off + top_len]);
        reseal_block_crc(&mut m[top_off..top_off + top_len]);
        overwrite_run_bytes(&*dir, run, &m);
        assert_corrupt(
            RunReader::open_expected(&*dir, &meta, UNIT),
            &format!("open_expected top {label}"),
        );
        let res = RunReader::open(&*dir, run, UNIT).and_then(|r| r.check(&TEST_KEY));
        assert_corrupt(res, &format!("open+check top {label}"));
    }

    // Swapping two valid data blocks between units triggers block-unit placement check.
    {
        let mut m = base.clone();
        let u1 = m[UNIT..UNIT * 2].to_vec();
        let u2 = m[UNIT * 2..UNIT * 3].to_vec();
        m[UNIT..UNIT * 2].copy_from_slice(&u2);
        m[UNIT * 2..UNIT * 3].copy_from_slice(&u1);
        overwrite_run_bytes(&*dir, run, &m);
        let r = RunReader::open(&*dir, run, UNIT).expect("open");
        assert_corrupt(r.get(&entries[0].0, &TEST_KEY), "swapped data blocks get");
        assert_corrupt(r.check(&TEST_KEY), "swapped data blocks check");
    }

    // Copying a valid run file to another run number fails header run-number check.
    {
        overwrite_run_bytes(&*dir, run, &base);
        let other = run_file_name(run + 9);
        let mut f = dir.create(&other).expect("create other");
        f.write_at(0, &base).expect("write other");
        f.sync().expect("sync other");
        assert_corrupt(RunReader::open(&*dir, run + 9, UNIT), "misplaced run file");
    }
}

#[test]
fn run_writer_rejects_invalid_inputs_and_empty_finish_cleans_up() {
    let disk = SimDisk::new(70, SimClock::new(0));
    let dir = disk.dir(DIR);
    let cfg = small_config(DEFAULT_FILTER_BITS);

    assert!(RunWriter::create(Arc::clone(&dir), 0, Lsn(1), Lsn(1), cfg).is_err());
    assert!(RunWriter::create(Arc::clone(&dir), 1, Lsn(5), Lsn(4), cfg).is_err());

    // Invalid configs.
    for bad in [
        RunConfig {
            unit_bytes: 2048,
            ..cfg
        },
        RunConfig {
            unit_bytes: 6000,
            ..cfg
        },
        RunConfig {
            block_bytes: 0,
            ..cfg
        },
        RunConfig {
            block_bytes: 6000,
            ..cfg
        },
        RunConfig {
            block_bytes: 128 << 10,
            ..cfg
        },
        RunConfig {
            run_bytes: 2048,
            ..cfg
        },
        RunConfig {
            filter_bits: 65,
            ..cfg
        },
        RunConfig {
            write_buffer_bytes: 512,
            ..cfg
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }

    // Empty finish fails and removes the temp file.
    let w = RunWriter::create(Arc::clone(&dir), 1, Lsn(1), Lsn(1), cfg).unwrap();
    assert!(w.finish().is_err());
    assert!(!dir.exists(&run_tmp_name(1)).unwrap());
    assert!(!dir.exists(&run_file_name(1)).unwrap());

    // Unsorted / duplicate keys rejected; abort removes temp file.
    let mut w = RunWriter::create(Arc::clone(&dir), 2, Lsn(1), Lsn(1), cfg).unwrap();
    w.push(b"bbb", Some(b"1")).unwrap();
    assert!(w.push(b"bbb", Some(b"2")).is_err());
    assert!(w.push(b"aaa", Some(b"3")).is_err());
    w.abort().unwrap();
    assert!(!dir.exists(&run_tmp_name(2)).unwrap());

    // Directory with larger write unit than config is refused.
    let big_disk = SimDisk::new(71, SimClock::new(0));
    big_disk.set_write_unit(8192);
    assert!(RunWriter::create(big_disk.dir(DIR), 1, Lsn(1), Lsn(1), cfg).is_err());
}

#[test]
fn deterministic_bytes_for_identical_inputs() {
    let entries: Vec<_> = (0..120u32)
        .map(|i| {
            (
                format!("det-{i:05}").into_bytes(),
                Some(vec![(i % 251) as u8; 160]),
            )
        })
        .collect();
    let cfg = RunConfig {
        run_bytes: 512 << 10,
        ..small_config(DEFAULT_FILTER_BITS)
    };
    let d1 = SimDisk::new(80, SimClock::new(0));
    let d2 = SimDisk::new(81, SimClock::new(0));
    let m1 = write_run_entries(d1.dir(DIR), 1, Lsn(3), Lsn(9), cfg, &entries);
    let m2 = write_run_entries(d2.dir(DIR), 1, Lsn(3), Lsn(9), cfg, &entries);
    assert_eq!(m1, m2);
    assert_eq!(
        read_run_bytes(&*d1.dir(DIR), 1),
        read_run_bytes(&*d2.dir(DIR), 1)
    );
}

#[test]
fn filter_defaults_and_key_separation() {
    assert_eq!(DEFAULT_FILTER_BITS, 10);
    assert_eq!(DEFAULT_FILTER_PROBES, 7);
    assert_eq!(probes_for_bits(DEFAULT_FILTER_BITS), DEFAULT_FILTER_PROBES);
    assert!(BloomFilter::build(&[], &TEST_KEY, 10).is_none());
    assert!(BloomFilter::build(&[b"a"], &TEST_KEY, 0).is_none());
    assert!(BloomFilter::from_hashes(&[], 10).is_none());
    assert!(BloomFilter::from_hashes(&[1], 0).is_none());

    let other_key = *b"fedcba9876543210";
    assert_ne!(
        key_hash(&TEST_KEY, b"sample"),
        key_hash(&other_key, b"sample")
    );

    let f = BloomFilter::build(&[b"one", b"two", b"three"], &TEST_KEY, 10).unwrap();
    let mut encoded = Vec::new();
    f.encode_into(&mut encoded);
    assert_eq!(encoded.len(), f.encoded_len());
    let decoded = BloomFilter::decode(&encoded).unwrap();
    assert_eq!(decoded, f);
    for k in [&b"one"[..], &b"two"[..], &b"three"[..]] {
        assert!(decoded.may_contain(&TEST_KEY, k));
    }
}

#[test]
fn filter_false_positive_rate_over_one_million_keys() {
    const TOTAL: usize = 1_000_000;
    let mut rng = Rng::new(0x5eed_1000_0001);
    let mut key = [0u8; 32];

    // 1. Single filter over 1,000,000 distinct 32-byte keys at default 10 bits/key (7 probes).
    let mut present_hashes = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
        rng.fill(&mut key[8..]);
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        present_hashes.push(key_hash(&TEST_KEY, &key));
    }
    let filter = BloomFilter::from_hashes(&present_hashes, DEFAULT_FILTER_BITS).expect("filter");
    assert_eq!(filter.probes(), DEFAULT_FILTER_PROBES);
    assert_eq!(filter.bit_len(), (TOTAL as u32) * DEFAULT_FILTER_BITS);

    // Zero false negatives across all 1,000,000 inserted keys.
    for &h in &present_hashes {
        assert!(filter.may_contain_hash(h), "false negative in Bloom filter");
    }

    // Probe 1,000,000 disjoint 32-byte absent keys (prefix tagged with high bit set).
    let mut false_positives = 0usize;
    for i in 0..TOTAL {
        rng.fill(&mut key[8..]);
        key[..8].copy_from_slice(&((i as u64) | (1u64 << 63)).to_le_bytes());
        if filter.may_contain(&TEST_KEY, &key) {
            false_positives += 1;
        }
    }
    let fpr = false_positives as f64 / TOTAL as f64;
    println!(
        "filter_1m_single: bits_per_key={DEFAULT_FILTER_BITS} probes={} fp={false_positives}/{TOTAL} fpr={:.6} ({:.4}%)",
        filter.probes(),
        fpr,
        fpr * 100.0
    );
    assert!(
        (0.005..=0.012).contains(&fpr),
        "unexpected 1M single-filter FPR: {false_positives}/{TOTAL} ({fpr:.6})"
    );

    // 2. Partitioned per-index-block filters (40 blocks x 25,000 keys = 1,000,000 keys,
    //    matching ~26,452 keys per 16 KiB index block at defaults).
    const BLOCKS: usize = 40;
    const PER_BLOCK: usize = TOTAL / BLOCKS;
    let mut block_fp = 0usize;
    for b in 0..BLOCKS {
        let slice = &present_hashes[b * PER_BLOCK..(b + 1) * PER_BLOCK];
        let bf = BloomFilter::from_hashes(slice, DEFAULT_FILTER_BITS).expect("block filter");
        for &h in slice {
            assert!(bf.may_contain_hash(h), "false negative in block filter");
        }
        for i in 0..PER_BLOCK {
            rng.fill(&mut key[8..]);
            key[..8].copy_from_slice(&(((b * PER_BLOCK + i) as u64) | (1u64 << 62)).to_le_bytes());
            if bf.may_contain(&TEST_KEY, &key) {
                block_fp += 1;
            }
        }
    }
    let block_fpr = block_fp as f64 / TOTAL as f64;
    println!(
        "filter_1m_blocks: blocks={BLOCKS} keys_per_block={PER_BLOCK} fp={block_fp}/{TOTAL} fpr={:.6} ({:.4}%)",
        block_fpr,
        block_fpr * 100.0
    );
    assert!(
        (0.005..=0.012).contains(&block_fpr),
        "unexpected 1M per-block FPR: {block_fp}/{TOTAL} ({block_fpr:.6})"
    );
}

#[test]
fn runs_are_created_empty_and_every_byte_is_written_once() {
    let configs = [
        (
            "small-filtered",
            RunConfig {
                unit_bytes: UNIT,
                block_bytes: UNIT,
                run_bytes: 512 << 10,
                filter_bits: DEFAULT_FILTER_BITS,
                filter_key: TEST_KEY,
                write_buffer_bytes: UNIT * 2,
            },
            150usize,
        ),
        (
            "default-filtered",
            RunConfig {
                filter_key: TEST_KEY,
                ..RunConfig::default()
            },
            1200usize,
        ),
    ];

    for (label, cfg, count) in configs {
        let disk = SimDisk::new(90, SimClock::new(0));
        disk.record_rewrites();
        let (dir, trace) = TracingDir::new(disk.dir(DIR));
        let entries: Vec<_> = (0..count)
            .map(|i| {
                (
                    format!("once-key-{i:08}").into_bytes(),
                    Some(vec![(i % 239) as u8; 200]),
                )
            })
            .collect();
        let meta = write_run_entries(dir.clone(), 1, Lsn(1), Lsn(count as u64), cfg, &entries);
        let file_len = u64::from(meta.header.units) * cfg.unit_bytes as u64;
        assert_eq!(
            trace.prepare_calls.load(Ordering::SeqCst),
            0,
            "{label}: must not pre-fill run with begin_prepare"
        );
        assert_eq!(
            trace.set_len_calls.load(Ordering::SeqCst),
            0,
            "{label}: must not zero-extend run with set_len"
        );
        assert_eq!(
            trace.bytes_written.load(Ordering::SeqCst),
            file_len,
            "{label}: bytes written must equal final file size exactly (written once)"
        );

        // Verify written byte ranges are pairwise disjoint and exactly tile [0, file_len).
        let mut ranges: Vec<(u64, u64)> = trace
            .ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Write(_, off, len) => Some((off, off + len as u64)),
                _ => None,
            })
            .collect();
        ranges.sort_unstable();
        let mut cursor = 0u64;
        for (start, end) in ranges {
            assert_eq!(start, cursor, "{label}: gap or overlap in written ranges");
            assert_eq!((end - start) % cfg.unit_bytes as u64, 0);
            cursor = end;
        }
        assert_eq!(
            cursor, file_len,
            "{label}: written ranges did not cover file"
        );
        let rewrites = disk.take_rewrites();
        assert!(
            rewrites.is_empty(),
            "{label}: unexpected rewritten sectors: {rewrites:?}"
        );
        assert_eq!(disk.stats().rewritten_sectors, 0);
    }
}

#[test]
fn next_run_number_advances_past_orphans_after_crash_and_never_wraps() {
    let disk = SimDisk::new(95, SimClock::new(0));
    let dir = disk.dir(DIR);
    let cfg = small_config(DEFAULT_FILTER_BITS);

    assert_eq!(next_run_number(&*dir, 0).unwrap(), 1);
    assert_eq!(next_run_number(&*dir, 1).unwrap(), 1);

    // Finalize run 1 (manifest floor moves to 2).
    let entries = vec![(b"a".to_vec(), Some(b"1".to_vec()))];
    write_run_entries(Arc::clone(&dir), 1, Lsn(1), Lsn(1), cfg, &entries);
    assert_eq!(next_run_number(&*dir, 2).unwrap(), 2);

    // Simulate a crash leaving an orphan temporary run file (run 2).
    let mut orphan_tmp =
        RunWriter::create(Arc::clone(&dir), 2, Lsn(2), Lsn(2), cfg).expect("create tmp");
    orphan_tmp.push(b"b", Some(b"2")).unwrap();
    dir.sync().unwrap();
    disk.crash();
    drop(orphan_tmp);
    assert!(dir.exists(&run_tmp_name(2)).unwrap());
    assert!(!dir.exists(&run_file_name(2)).unwrap());
    assert_eq!(next_run_number(&*dir, 2).unwrap(), 3);

    // Simulate a crash leaving a whole orphan finalized run file (run 6) not in the manifest.
    write_run_entries(Arc::clone(&dir), 6, Lsn(3), Lsn(3), cfg, &entries);
    disk.crash();
    assert_eq!(next_run_number(&*dir, 2).unwrap(), 7);
    assert_eq!(next_run_number(&*dir, 10).unwrap(), 10);

    // Unrelated and invalid names are ignored.
    for ignored in [
        "00000000000000000000.run",
        "00000000000000000000.run.tmp",
        "MANIFEST-00000000000000000099",
        "00000000000000000099.jseg",
        "99.run",
        "notes.txt",
    ] {
        assert_eq!(parse_run_name(ignored), None);
        assert_eq!(parse_run_tmp_name(ignored), None);
        drop(dir.create(ignored).unwrap());
    }
    assert_eq!(next_run_number(&*dir, 2).unwrap(), 7);

    // Exhaustion at u64::MAX returns StoreError::Full instead of wrapping to 0.
    let max_name = run_file_name(u64::MAX);
    drop(dir.create(&max_name).unwrap());
    assert!(matches!(
        next_run_number(&*dir, 1),
        Err(StoreError::Full(_))
    ));
}

#[test]
fn crash_during_run_write_never_leaves_partial_named_run() {
    let cfg = RunConfig {
        unit_bytes: UNIT,
        block_bytes: UNIT,
        run_bytes: 256 << 10,
        filter_bits: DEFAULT_FILTER_BITS,
        filter_key: TEST_KEY,
        write_buffer_bytes: UNIT,
    };
    let entries: Vec<_> = (0..60u32)
        .map(|i| {
            (
                format!("crash-k-{i:04}").into_bytes(),
                Some(vec![(i % 173) as u8; 200]),
            )
        })
        .collect();

    // Verify faults on write and sync clean up the temp file and leave no named run.
    let mut saw_ok = false;
    let mut saw_err = false;
    for seed in 1..=30u64 {
        let disk = SimDisk::new(200 + seed, SimClock::new(0));
        let faults = Faults {
            crash_tear_block: (1, 1),
            crash_scramble: (1, 1),
            write_fail: if seed % 2 == 0 { (1, 5) } else { (0, 1) },
            sync_fail: if seed % 2 == 1 { (1, 3) } else { (0, 1) },
            ..Faults::default()
        };
        disk.set_faults(faults);

        let dir = disk.dir(DIR);
        let res = (|| -> Result<RunMeta, StoreError> {
            let mut w = RunWriter::create(Arc::clone(&dir), 1, Lsn(1), Lsn(60), cfg)?;
            for (k, v) in &entries {
                w.push(k, v.as_deref())?;
            }
            w.finish()
        })();

        disk.set_faults(Faults {
            crash_tear_block: (1, 1),
            crash_scramble: (1, 1),
            ..Faults::default()
        });
        match res {
            Ok(meta) => {
                saw_ok = true;
                // Already synced and directory-synced; must survive crash intact.
                disk.crash();
                let r = RunReader::open_expected(&*dir, &meta, UNIT).expect("intact after finish");
                r.check(&TEST_KEY).expect("check after crash");
                assert_eq!(collect_all(&r), entries);
            }
            Err(_) => {
                saw_err = true;
                disk.crash();
                assert!(
                    !dir.exists(&run_file_name(1)).unwrap(),
                    "seed {seed}: failed write/sync left a named .run file"
                );
                if dir.exists(&run_tmp_name(1)).unwrap() {
                    assert_eq!(next_run_number(&*dir, 1).unwrap(), 2);
                }
            }
        }
    }
    assert!(
        saw_ok && saw_err,
        "expected both clean finishes and injected failures"
    );
}
