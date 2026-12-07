//! Opt-in zero-free segment reuse (`WalConfig::reuse_segments`).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zr_base::chain::siphash24;
use zr_base::crc32c;
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Dir, DirLock, Faults, File, Pending, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SECRET: u64 = 0x42a1_9c8d_7e6f_5031;
const SEG: u64 = 8192;
const DIR: &str = "wal";

fn sim(seed: u64, unit: usize) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_write_unit(unit);
    (disk, clock)
}

fn open(disk: &SimDisk, reuse: usize) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEG,
            reuse_segments: reuse,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn append(wal: &mut Wal, clock: &SimClock, payloads: &[&[u8]]) -> Result<Lsn, LogError> {
    let mut records = Records::new();
    for p in payloads {
        records.push(p);
    }
    wal.begin_append(&records)?;
    loop {
        if let Some(res) = wal.poll_append() {
            return res;
        }
        clock.advance(25_000);
    }
}

fn seg_name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn pool_name(seq: u64) -> String {
    format!("{seq:010}.pool")
}

fn magic_v5(secret: u64, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB5magc");
    let raw = siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

fn seal_v5(secret: u64, seq: u64, tail: &[u8]) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(b"ZRB5seal");
    let mut msg = [0u8; 52];
    msg[..8].copy_from_slice(&seq.to_le_bytes());
    msg[8..].copy_from_slice(tail);
    siphash24(&key, &msg) as u32
}

fn replay_all(wal: &mut Wal) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let first = wal.first();
    wal.replay(first, &mut |_, p| {
        out.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    out
}

#[test]
fn reuse_defaults_to_zero_and_pools_nothing() {
    assert_eq!(WalConfig::default().reuse_segments, 0);
    let (disk, clock) = sim(1, 4096);
    let mut wal = open(&disk, 0).unwrap();
    let payload = vec![0x33u8; 3000];
    let mut lsn = Lsn::ZERO;
    for _ in 0..8 {
        lsn = append(&mut wal, &clock, &[&payload]).unwrap();
    }
    wal.release_before(lsn).unwrap();
    let names = disk.dir(DIR).list().unwrap();
    assert!(
        names.iter().all(|n| !n.ends_with(".pool")),
        "unexpected pool files: {names:?}"
    );
    assert_eq!(disk.stats().renamed_in, 0);
    for name in names.iter().filter(|n| n.ends_with(".seg")) {
        let bytes = disk.read_file(DIR, name).unwrap();
        if bytes[..8] == *b"ZRWAL\0\0\x05" {
            assert_eq!(bytes[56], 0, "{name} must be kind 0 when reuse is off");
        }
    }
}

#[test]
fn reuse_bounds_pool_renames_into_kind_1_and_cuts_prepare_writes() {
    let run = |reuse: usize| {
        let (disk, clock) = sim(2, 4096);
        disk.record_rewrites();
        let mut wal = open(&disk, reuse).unwrap();
        let payload = vec![0x5au8; 3000];
        let mut model = Vec::new();
        for round in 0..24u8 {
            let mut p = payload.clone();
            p[0] = round;
            let lsn = append(&mut wal, &clock, &[&p]).unwrap();
            model.push(p);
            if round % 3 == 2 {
                wal.release_before(lsn).unwrap();
                let pools: Vec<_> = disk
                    .dir(DIR)
                    .list()
                    .unwrap()
                    .into_iter()
                    .filter(|n| n.ends_with(".pool"))
                    .collect();
                assert!(
                    pools.len() <= reuse,
                    "pool exceeded bound {reuse}: {pools:?}"
                );
            }
        }
        assert_eq!(
            disk.stats().rewritten_sectors,
            0,
            "inherited bytes must not count as rewritten sectors (reuse={reuse})"
        );
        let first = wal.first().0 as usize;
        assert_eq!(replay_all(&mut wal), model[first - 1..]);
        let kind1_seen = disk
            .dir(DIR)
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| n.ends_with(".seg"))
            .filter_map(|n| disk.read_file(DIR, &n))
            .any(|b| b[..8] == *b"ZRWAL\0\0\x05" && b[56] == 1);
        drop(wal);
        disk.crash();
        let mut reopened = open(&disk, reuse).unwrap();
        let first = reopened.first().0 as usize;
        assert_eq!(replay_all(&mut reopened), model[first - 1..]);
        (disk.stats(), kind1_seen)
    };

    let (off, off_k1) = run(0);
    let (on, on_k1) = run(2);
    assert!(!off_k1);
    assert_eq!(off.renamed_in, 0);
    assert!(on_k1, "expected at least one kind-1 reused segment");
    assert!(on.renamed_in > 0, "expected renames onto .seg");
    assert!(
        on.syncs < off.syncs,
        "reuse should avoid file syncs from zero-fill and truncation: on={} off={}",
        on.syncs,
        off.syncs
    );
}

#[test]
fn unit_below_512_and_format_3_segments_are_never_pooled() {
    // Unit 1 never pools.
    let (disk, clock) = sim(3, 1);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x11u8; 3000];
    let mut last = Lsn::ZERO;
    for _ in 0..8 {
        last = append(&mut wal, &clock, &[&payload]).unwrap();
    }
    wal.release_before(last).unwrap();
    assert!(
        disk.dir(DIR)
            .list()
            .unwrap()
            .iter()
            .all(|n| !n.ends_with(".pool")),
        "unit 1 must never pool"
    );

    // Format 3 segments are read, upgraded to format 5 on append, and removed
    // (never pooled) on release.
    let (disk, clock) = sim(4, 4096);
    let mut seg1 = vec![0u8; SEG as usize];
    seg1[..8].copy_from_slice(b"ZRWAL\0\0\x03");
    seg1[8..16].copy_from_slice(&1u64.to_le_bytes());
    seg1[16..24].copy_from_slice(&1u64.to_le_bytes());
    seg1[24..32].copy_from_slice(&SEG.to_le_bytes());
    seg1[48..56].copy_from_slice(&SECRET.to_le_bytes());
    let crc = crc32c(&seg1[..60]);
    seg1[60..64].copy_from_slice(&crc.to_le_bytes());
    let dir = disk.dir(DIR);
    let mut f = dir.create(&seg_name(1)).unwrap();
    f.write_at(0, &seg1).unwrap();
    f.sync().unwrap();
    dir.sync().unwrap();

    let mut wal = open(&disk, 2).unwrap();
    let lsn = append(&mut wal, &clock, &[b"after-v3"]).unwrap();
    assert_eq!(lsn, Lsn(1));
    wal.release_before(Lsn(1)).unwrap();
    assert!(
        !dir.exists(&pool_name(1)).unwrap(),
        "format-3 segment must never be pooled"
    );
    assert!(!dir.exists(&seg_name(1)).unwrap());
}

#[test]
fn open_ignores_pool_contents_and_removes_wrong_sized_or_surplus_pool_files() {
    let (disk, clock) = sim(5, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x77u8; 3000];
    let mut last = Lsn::ZERO;
    for _ in 0..6 {
        last = append(&mut wal, &clock, &[&payload]).unwrap();
    }
    wal.release_before(last).unwrap();
    let first_after_release = wal.first();
    drop(wal);

    let dir = disk.dir(DIR);
    // Corrupt bytes of an existing pool file, add a short one, a long one, and
    // surplus right-sized ones.
    for (name, len, fill) in [
        (pool_name(1), SEG as usize, 0xffu8),
        (pool_name(900), 123, 0xaa),
        (pool_name(901), SEG as usize + 512, 0xbb),
        (pool_name(902), SEG as usize, 0xcc),
        (pool_name(903), SEG as usize, 0xdd),
        (pool_name(904), SEG as usize, 0xee),
    ] {
        let mut f = dir
            .open(&name)
            .unwrap_or_else(|_| dir.create(&name).unwrap());
        f.set_len(0).unwrap();
        f.write_at(0, &vec![fill; len]).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();

    let wal = open(&disk, 2).unwrap();
    assert_eq!(wal.first(), first_after_release, "first never moves back");
    let pools: Vec<_> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".pool"))
        .collect();
    // One pool file may have been popped to prepare the spare; at most 2 remain.
    assert!(pools.len() <= 2, "surplus pool files left: {pools:?}");
    assert!(!dir.exists(&pool_name(900)).unwrap());
    assert!(!dir.exists(&pool_name(901)).unwrap());
}

struct FailOnceRename {
    inner: Arc<dyn Dir>,
    fail_rename: AtomicBool,
    fail_sync_after_rename: AtomicBool,
}

impl Dir for FailOnceRename {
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
        if self.fail_rename.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected rename failure"));
        }
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        if self.fail_sync_after_rename.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected dir sync failure"));
        }
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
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
fn release_and_prepare_rename_failures_preserve_log_and_rekey_retry() {
    // 1. Release rename failure leaves segment in the log and `first` unchanged.
    let (disk, clock) = sim(6, 4096);
    let wrapped = Arc::new(FailOnceRename {
        inner: disk.dir(DIR),
        fail_rename: AtomicBool::new(false),
        fail_sync_after_rename: AtomicBool::new(false),
    });
    let mut wal = Wal::open_with_secret(
        wrapped.clone(),
        WalConfig {
            segment_size: SEG,
            reuse_segments: 2,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    let payload = vec![0x22u8; 3000];
    let mut last = Lsn::ZERO;
    for _ in 0..4 {
        last = append(&mut wal, &clock, &[&payload]).unwrap();
    }
    wrapped.fail_rename.store(true, Ordering::SeqCst);
    assert!(wal.release_before(last).is_err());
    assert_eq!(wal.first(), Lsn(1));
    // Retry succeeds and pools segment 1 (which holds LSNs 1 and 2; segment 2 starts at 3).
    wal.release_before(Lsn(3)).unwrap();
    assert!(disk.dir(DIR).exists(&pool_name(1)).unwrap());

    // 2. Prepare rename fails at dir.sync() (S.seg exists with doubtful name):
    //    `roll_on` removes S.seg unwritten and retries by zero-filling,
    //    rekeying the rolling batch from kind 1 to kind 0.
    wrapped.fail_sync_after_rename.store(true, Ordering::SeqCst);
    let mut model = replay_all(&mut wal);
    for _ in 0..4 {
        let p = vec![0x44u8; 3000];
        append(&mut wal, &clock, &[&p]).unwrap();
        model.push(p);
    }
    let first = wal.first();
    drop(wal);
    disk.crash();
    let mut reopened = open(&disk, 2).unwrap();
    assert_eq!(reopened.first(), first);
    assert_eq!(replay_all(&mut reopened), model);

    // 3. Release dir.sync() failure stops subsequent releases until reopen.
    let wrapped2 = Arc::new(FailOnceRename {
        inner: disk.dir(DIR),
        fail_rename: AtomicBool::new(false),
        fail_sync_after_rename: AtomicBool::new(false),
    });
    let mut wal = Wal::open_with_secret(
        wrapped2.clone(),
        WalConfig {
            segment_size: SEG,
            reuse_segments: 4,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    let mut lsn = wal.last();
    for _ in 0..4 {
        lsn = append(&mut wal, &clock, &[&payload]).unwrap();
    }
    wrapped2
        .fail_sync_after_rename
        .store(true, Ordering::SeqCst);
    assert!(wal.release_before(lsn).is_err());
    assert!(
        wal.release_before(lsn).is_err(),
        "release must stay stopped"
    );
}

#[test]
fn close_clears_chance_magic_at_reused_tail_and_reopen_trusts_closed() {
    let (disk, clock) = sim(7, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x66u8; 3000];
    let mut model = Vec::new();
    // Drive until the active segment is kind 1 and holds one batch (offset 4096).
    let active_seq = loop {
        let lsn = append(&mut wal, &clock, &[&payload]).unwrap();
        model.push(payload.clone());
        let _ = wal.release_before(lsn);
        let mut segs: Vec<u64> = disk
            .dir(DIR)
            .list()
            .unwrap()
            .into_iter()
            .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
            .collect();
        segs.sort_unstable();
        if let Some(&s) = segs.iter().rev().find(|&&s| {
            disk.read_file(DIR, &seg_name(s))
                .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05" && b[56] == 1)
        }) {
            break s;
        }
    };
    // Plant M_S by chance at offset 4096 + 44 (with non-zero failing seal).
    let name = seg_name(active_seq);
    let magic = magic_v5(SECRET, active_seq);
    let mut f = disk.dir(DIR).open(&name).unwrap();
    let mut fake = [0x99u8; 48];
    fake[44..48].copy_from_slice(&magic);
    f.write_at(4096, &fake).unwrap();
    f.sync().unwrap();
    drop(f);

    wal.close().unwrap();
    drop(wal);
    let after = disk.read_file(DIR, &name).unwrap();
    assert_eq!(&after[4096 + 44..4096 + 48], &[0, 0, 0, 0]);
    let mut reopened = open(&disk, 2).unwrap();
    let first = reopened.first().0 as usize;
    assert_eq!(replay_all(&mut reopened), model[first - 1..]);
}

#[test]
fn torn_all_zero_body_batch_over_earlier_life_settles_without_refusal() {
    for partial_magic in [false, true] {
        let (disk, clock) = sim(8 + u64::from(partial_magic), 4096);
        let mut wal = open(&disk, 2).unwrap();
        let payload = vec![0x88u8; 3000];
        let mut model = Vec::new();
        let active_seq = loop {
            let lsn = append(&mut wal, &clock, &[&payload]).unwrap();
            model.push(payload.clone());
            let _ = wal.release_before(lsn);
            let mut segs: Vec<u64> = disk
                .dir(DIR)
                .list()
                .unwrap()
                .into_iter()
                .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
                .collect();
            segs.sort_unstable();
            if let Some(&s) = segs.iter().rev().find(|&&s| {
                disk.read_file(DIR, &seg_name(s))
                    .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05" && b[56] == 1)
            }) {
                break s;
            }
        };
        let next_lsn = wal.last().next().0;
        let parent = wal.last_chain_hash();
        drop(wal);

        // Craft a kind-1 header for one empty record (body = [0, 0, 0, 0]),
        // placed at offset 4096 with non-zero earlier-life bytes in the body.
        let body_crc = crc32c(&[0u8; 4]);
        let mut hdr = [0u8; 48];
        hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        hdr[8..16].copy_from_slice(&next_lsn.to_le_bytes());
        hdr[24..32].copy_from_slice(&parent.to_le_bytes());
        hdr[32..36].copy_from_slice(&4u32.to_le_bytes());
        hdr[36..40].copy_from_slice(&body_crc.to_le_bytes());
        let pad = (4096u32 - 48 - 4) << 16;
        hdr[40..44].copy_from_slice(&pad.to_le_bytes());
        hdr[44..48].copy_from_slice(&magic_v5(SECRET, active_seq));
        let seal = seal_v5(SECRET, active_seq, &hdr[4..48]);
        hdr[0..4].copy_from_slice(&seal.to_le_bytes());
        if partial_magic {
            // Simulate a write stopped inside byte 46 of `E` (class 3b).
            hdr[46] ^= 0xff;
            hdr[47] ^= 0xff;
        }
        let mut f = disk.dir(DIR).open(&seg_name(active_seq)).unwrap();
        f.write_at(4096, &hdr).unwrap();
        f.write_at(4096 + 48, &[0xaa; 64]).unwrap();
        f.sync().unwrap();
        drop(f);

        // Inject sync failures while opening so partial settle prefixes are re-opened.
        disk.set_faults(Faults {
            sync_fail: (1, 2),
            write_fail: (1, 3),
            ..Faults::default()
        });
        let mut reopened = loop {
            match open(&disk, 2) {
                Ok(w) => break w,
                Err(LogError::Io(_)) => disk.crash(),
                Err(e) => panic!("partial_magic={partial_magic}: unexpected refusal: {e}"),
            }
        };
        let first = reopened.first().0 as usize;
        assert_eq!(replay_all(&mut reopened), model[first - 1..]);
    }
}

#[test]
fn reader_in_released_and_reused_segment_gets_out_of_range() {
    let (disk, clock) = sim(11, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let mut reader = wal.wal_reader();
    let p1 = vec![0x12u8; 300];
    let p2 = vec![0x34u8; 3000];
    append(&mut wal, &clock, &[&p1, &p1]).unwrap();
    // Position reader cursor inside segment 1 (read only record 1 of 2).
    let mut seen = Vec::new();
    let next = reader
        .read(Lsn(1), 1, &mut |lsn, p| {
            seen.push((lsn, p.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(next, Lsn(2));

    // Roll several segments, releasing segment 1 into the pool and reusing it.
    let mut last = Lsn(2);
    for _ in 0..8 {
        last = append(&mut wal, &clock, &[&p2]).unwrap();
    }
    wal.release_before(last).unwrap();
    for _ in 0..4 {
        append(&mut wal, &clock, &[&p2]).unwrap();
    }
    assert!(disk.stats().renamed_in > 0);
    let err = reader.read(Lsn(2), 1, &mut |_, _| Ok(())).unwrap_err();
    assert!(
        matches!(err, LogError::OutOfRange(Lsn(2))),
        "expected OutOfRange(2), got {err:?}"
    );
}

#[test]
fn scrub_ends_kind_1_segment_without_next_header_at_first_hole() {
    let (disk, clock) = sim(12, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x55u8; 3000];
    for _ in 0..10 {
        let last = append(&mut wal, &clock, &[&payload]).unwrap();
        let _ = wal.release_before(last);
    }
    // Keep one sealed kind-1 segment followed by a live segment.
    let dir = disk.dir(DIR);
    let mut segs: Vec<u64> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
        .collect();
    segs.sort_unstable();
    let sealed_k1 = *segs
        .iter()
        .find(|&&s| {
            disk.read_file(DIR, &seg_name(s))
                .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05" && b[56] == 1)
        })
        .expect("a kind-1 segment");
    // Ensure a segment after sealed_k1 exists and is headed.
    while !disk
        .read_file(DIR, &seg_name(sealed_k1 + 2))
        .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05")
    {
        append(&mut wal, &clock, &[&payload]).unwrap();
    }
    // Corrupt the header of sealed_k1 + 1 so scrub reads sealed_k1 with `until = None`.
    assert!(disk.corrupt(DIR, &seg_name(sealed_k1 + 1), 10, 0x01));
    let mut scrub = wal.scrubber().unwrap();
    let mut reported = Vec::new();
    loop {
        let step = scrub.step(1 << 20);
        if let Some(d) = step.damage {
            reported.push(d);
        }
        if step.passed {
            break;
        }
    }
    assert_eq!(reported.len(), 1, "unexpected scrub damage: {reported:?}");
    assert_eq!(reported[0].unit, seg_name(sealed_k1 + 1));
}

#[test]
fn earlier_header_above_log_is_blank_but_between_segments_or_foreign_is_refused() {
    let (disk, clock) = sim(13, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x39u8; 3000];
    let mut model = Vec::new();
    for _ in 0..4 {
        append(&mut wal, &clock, &[&payload]).unwrap();
        model.push(payload.clone());
    }
    let seg1 = disk.read_file(DIR, &seg_name(1)).unwrap();
    wal.release_before(Lsn(3)).unwrap();
    let first = wal.first();
    drop(wal);

    // Highest headed segment + 1 carrying seg1's header (same secret, format 5)
    // is removed as a blank when reuse is enabled.
    let dir = disk.dir(DIR);
    let mut segs: Vec<u64> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
        .collect();
    segs.sort_unstable();
    let spare = *segs.last().unwrap();
    let mut f = dir.open(&seg_name(spare)).unwrap();
    f.write_at(0, &seg1).unwrap();
    f.sync().unwrap();
    drop(f);
    let mut reopened = open(&disk, 2).unwrap();
    assert_eq!(reopened.first(), first);
    assert_eq!(replay_all(&mut reopened), model[first.0 as usize - 1..]);
    drop(reopened);

    // Same header carrying a foreign secret is refused.
    let mut foreign = seg1.clone();
    foreign[48..56].copy_from_slice(&(SECRET ^ 1).to_le_bytes());
    let crc = crc32c(&foreign[..60]);
    foreign[60..64].copy_from_slice(&crc.to_le_bytes());
    let mut f = dir.open(&seg_name(spare)).unwrap();
    f.write_at(0, &foreign).unwrap();
    f.sync().unwrap();
    drop(f);
    match open(&disk, 2) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert!(
                detail.contains("carries the header of segment 1"),
                "{detail}"
            );
        }
        Err(e) => panic!("expected foreign-secret refusal, got {e:?}"),
        Ok(_) => panic!("expected foreign-secret refusal, opened instead"),
    }

    // Restoring seg1's own secret with a torn header (byte 63 non-zero) over
    // earlier bytes opens cleanly as a blank.
    let mut torn = seg1.clone();
    torn[10] ^= 0x55;
    torn[63] |= 0x01;
    let mut f = dir.open(&seg_name(spare)).unwrap();
    f.write_at(0, &torn).unwrap();
    f.sync().unwrap();
    drop(f);
    let mut reopened = open(&disk, 2).unwrap();
    assert_eq!(replay_all(&mut reopened), model[first.0 as usize - 1..]);

    // Keeping an earlier header between two live segments is refused with
    // "carries the header of segment 1".
    append(&mut reopened, &clock, &[&payload]).unwrap();
    append(&mut reopened, &clock, &[&payload]).unwrap();
    drop(reopened);
    let mut segs: Vec<u64> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
        .filter(|&s| {
            disk.read_file(DIR, &seg_name(s))
                .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05")
        })
        .collect();
    segs.sort_unstable();
    let mid = segs[segs.len() - 2];
    let mut f = dir.open(&seg_name(mid)).unwrap();
    f.write_at(0, &seg1).unwrap();
    f.sync().unwrap();
    drop(f);
    match open(&disk, 2) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert!(
                detail.contains(&format!("segment {mid} carries the header of segment 1")),
                "{detail}"
            );
        }
        Err(e) => panic!("expected between-segments refusal, got {e:?}"),
        Ok(_) => panic!("expected between-segments refusal, opened instead"),
    }
}

#[test]
fn closed_spare_from_pool_with_rotated_zeros_rolls_safely_as_kind_1() {
    let (disk, clock) = sim(14, 4096);
    let mut wal = open(&disk, 2).unwrap();
    let payload = vec![0x71u8; 3000];
    let mut model = Vec::new();
    for _ in 0..6 {
        let lsn = append(&mut wal, &clock, &[&payload]).unwrap();
        model.push(payload.clone());
        let _ = wal.release_before(lsn);
    }
    // Overwrite bytes 0..64 of the prepared spare with zeros while leaving
    // non-zero earlier-life bytes at offset 4096 (simulating a rotated spare),
    // close cleanly, reopen with reuse enabled, roll into it, and crash.
    wal.close().unwrap();
    let spare_seq = disk
        .dir(DIR)
        .list()
        .unwrap()
        .into_iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse::<u64>().ok())
        .max()
        .unwrap();
    drop(wal);
    let mut f = disk.dir(DIR).open(&seg_name(spare_seq)).unwrap();
    f.write_at(0, &[0u8; 64]).unwrap();
    f.write_at(4096, &[0xde; 256]).unwrap();
    f.sync().unwrap();
    drop(f);

    let mut wal = open(&disk, 2).unwrap();
    let mut rolled = false;
    for _ in 0..3 {
        append(&mut wal, &clock, &[&payload]).unwrap();
        model.push(payload.clone());
        if disk
            .read_file(DIR, &seg_name(spare_seq))
            .is_some_and(|b| b[..8] == *b"ZRWAL\0\0\x05")
        {
            rolled = true;
            break;
        }
    }
    assert!(rolled);
    assert_eq!(disk.read_file(DIR, &seg_name(spare_seq)).unwrap()[56], 1);
    drop(wal);
    disk.crash();
    let mut reopened = open(&disk, 2).unwrap();
    let first = reopened.first().0 as usize;
    assert_eq!(replay_all(&mut reopened), model[first - 1..]);
}
