//! Integration tests for bounded multi-range reads (`<= 20` ranges per call,
//! one independent result per range).

use std::fs;
use std::io;
use std::path::PathBuf;

use zero_rs_io::{Dir, SimClock, SimDisk, StdDir, StdOptions};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "zr-io-read-ranges-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
        .collect()
}

#[test]
fn sim_file_read_ranges_up_to_twenty_and_rejects_twenty_one() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock);
    let dir = disk.dir("store");
    let block = 512usize;
    let data = pattern(block * 20, 3);
    {
        let mut f = dir.create("a.run").unwrap();
        f.write_at(0, &data).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();

    let file = dir.open("a.run").unwrap();

    // Empty batch is allowed and returns empty results.
    let empty = file.read_ranges(&mut []).unwrap();
    assert!(empty.is_empty());
    let empty_direct = file.read_direct_ranges(&mut []).unwrap();
    assert!(empty_direct.is_empty());

    // Exactly 20 ranges succeed with isolated buffers.
    let mut bufs: Vec<Vec<u8>> = (0..SimDisk::MAX_READ_RANGES)
        .map(|_| vec![0u8; block])
        .collect();
    let mut reqs: Vec<(u64, &mut [u8])> = bufs
        .iter_mut()
        .enumerate()
        .map(|(i, b)| ((i * block) as u64, b.as_mut_slice()))
        .collect();
    let res = file.read_ranges(&mut reqs).unwrap();
    assert_eq!(res.len(), 20);
    for (i, r) in res.into_iter().enumerate() {
        assert_eq!(r.unwrap(), block, "range {i}");
        assert_eq!(bufs[i], data[i * block..(i + 1) * block]);
    }

    // 21 ranges are rejected with InvalidInput.
    let mut too_many_bufs: Vec<Vec<u8>> = (0..21).map(|_| vec![0u8; 16]).collect();
    let mut too_many: Vec<(u64, &mut [u8])> = too_many_bufs
        .iter_mut()
        .enumerate()
        .map(|(i, b)| ((i * 16) as u64, b.as_mut_slice()))
        .collect();
    let err = file.read_ranges(&mut too_many).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let err_direct = file.read_direct_ranges(&mut too_many).unwrap_err();
    assert_eq!(err_direct.kind(), io::ErrorKind::InvalidInput);

    let stats = disk.stats_in("store");
    assert_eq!(stats.read_batches, 1);
    assert_eq!(stats.read_batch_ranges, 20);
    assert_eq!(stats.max_read_batch, 20);
}

#[test]
fn sim_per_range_fault_isolates_failed_range_and_keeps_other_nineteen() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(11, clock);
    let dir = disk.dir("store");
    let block = 4096usize;
    let data = pattern(block * 20, 19);
    {
        let mut f = dir.create("b.run").unwrap();
        f.write_at(0, &data).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();

    // Inject failure on range index 7 only (offset 7 * block), direct read path.
    let bad_idx = 7usize;
    disk.fail_read_range_of("store", "b.run", (bad_idx * block) as u64, 0);

    let file = dir.open("b.run").unwrap();
    let mut bufs: Vec<Vec<u8>> = (0..20).map(|_| vec![0u8; block]).collect();
    let mut reqs: Vec<(u64, &mut [u8])> = bufs
        .iter_mut()
        .enumerate()
        .map(|(i, b)| ((i * block) as u64, b.as_mut_slice()))
        .collect();
    let res = file.read_direct_ranges(&mut reqs).unwrap();
    assert_eq!(res.len(), 20);
    for (i, r) in res.into_iter().enumerate() {
        if i == bad_idx {
            assert!(r.is_err(), "expected injected fault on range {bad_idx}");
        } else {
            assert_eq!(r.unwrap(), block, "range {i} must survive");
            assert_eq!(bufs[i], data[i * block..(i + 1) * block]);
        }
    }

    // Same isolation via cached Dir::read_ranges across multiple files plus one missing file.
    let mut names = Vec::new();
    let mut contents = Vec::new();
    for i in 0..6u8 {
        let name = format!("f{i}.run");
        let bytes = pattern(4096, i.wrapping_mul(17).wrapping_add(1));
        let mut f = dir.create(&name).unwrap();
        f.write_at(0, &bytes).unwrap();
        f.sync().unwrap();
        names.push(name);
        contents.push(bytes);
    }
    dir.sync().unwrap();
    disk.fail_read_range_of("store", "f2.run", 0, 0);

    let mut dbufs: Vec<Vec<u8>> = (0..8).map(|_| vec![0u8; 4096]).collect();
    let mut dreqs: Vec<(&str, u64, &mut [u8])> = Vec::new();
    let mut iter = dbufs.iter_mut();
    for name in &names {
        dreqs.push((name.as_str(), 0, iter.next().unwrap().as_mut_slice()));
    }
    // Missing file and invalid file name fail only their own slots.
    dreqs.push(("missing.run", 0, iter.next().unwrap().as_mut_slice()));
    dreqs.push(("bad/name", 0, iter.next().unwrap().as_mut_slice()));

    let dres = dir.read_direct_ranges(&mut dreqs).unwrap();
    assert_eq!(dres.len(), 8);
    assert!(dres[2].is_err(), "aimed range fault on f2.run");
    assert_eq!(
        dres[6].as_ref().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        dres[7].as_ref().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    for i in [0, 1, 3, 4, 5] {
        assert_eq!(*dres[i].as_ref().unwrap(), 4096);
        assert_eq!(dbufs[i], contents[i]);
    }
}

#[test]
fn sim_short_eof_range_does_not_fail_neighbors() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(23, clock);
    let dir = disk.dir("store");
    let data = pattern(1000, 9);
    {
        let mut f = dir.create("short.run").unwrap();
        f.write_at(0, &data).unwrap();
        f.sync().unwrap();
    }
    let file = dir.open("short.run").unwrap();
    let mut b0 = vec![0u8; 256];
    let mut b1 = vec![0u8; 256];
    let mut b2 = vec![0u8; 256];
    let mut reqs: Vec<(u64, &mut [u8])> = vec![
        (0, b0.as_mut_slice()),
        (900, b1.as_mut_slice()),
        (500, b2.as_mut_slice()),
    ];
    let res = file.read_ranges(&mut reqs).unwrap();
    assert_eq!(*res[0].as_ref().unwrap(), 256);
    assert_eq!(*res[1].as_ref().unwrap(), 100);
    assert_eq!(*res[2].as_ref().unwrap(), 256);
    assert_eq!(b0, data[0..256]);
    assert_eq!(&b1[..100], &data[900..1000]);
    assert_eq!(b2, data[500..756]);
}

#[test]
fn std_dir_and_file_read_ranges_work_and_isolate_errors() {
    let tmp = TempDir::new("std");
    let dir = StdDir::open(&tmp.0, StdOptions::default()).unwrap();
    let block = 4096usize;
    let mut contents = Vec::new();
    let mut names = Vec::new();
    for i in 0..6u8 {
        let name = format!("r{i}.run");
        let bytes = pattern(block * 2, i.wrapping_mul(29).wrapping_add(5));
        let mut f = dir.create(&name).unwrap();
        f.write_at(0, &bytes).unwrap();
        f.sync().unwrap();
        names.push(name);
        contents.push(bytes);
    }
    dir.sync().unwrap();

    // Multi-file Dir::read_ranges with one missing file and one EOF short range.
    let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| vec![0u8; block]).collect();
    let mut reqs: Vec<(&str, u64, &mut [u8])> = Vec::new();
    let mut iter = bufs.iter_mut();
    for (i, name) in names.iter().enumerate() {
        let off = if i.is_multiple_of(2) { 0 } else { block as u64 };
        reqs.push((name.as_str(), off, iter.next().unwrap().as_mut_slice()));
    }
    reqs.push(("absent.run", 0, iter.next().unwrap().as_mut_slice()));
    reqs.push((
        names[0].as_str(),
        (block * 2 - 128) as u64,
        iter.next().unwrap().as_mut_slice(),
    ));

    let res = dir.read_ranges(&mut reqs).unwrap();
    assert_eq!(res.len(), 8);
    for i in 0..6usize {
        let off = if i.is_multiple_of(2) { 0 } else { block };
        assert_eq!(*res[i].as_ref().unwrap(), block);
        assert_eq!(bufs[i], contents[i][off..off + block]);
    }
    assert_eq!(res[6].as_ref().unwrap_err().kind(), io::ErrorKind::NotFound);
    assert_eq!(*res[7].as_ref().unwrap(), 128);
    assert_eq!(&bufs[7][..128], &contents[0][block * 2 - 128..]);

    #[cfg(target_os = "linux")]
    if dir.uses_uring() {
        let st = dir.stats();
        assert!(
            st.ring_read_batches >= 1,
            "expected batched io_uring read submission, got {st:?}"
        );
        assert!(st.ring_read_ranges >= 7, "got {st:?}");
    }

    // Reject > 20 ranges on Dir as well as File.
    let mut extra_bufs: Vec<Vec<u8>> = (0..=StdDir::MAX_READ_RANGES)
        .map(|_| vec![0u8; 8])
        .collect();
    let mut extra: Vec<(&str, u64, &mut [u8])> = extra_bufs
        .iter_mut()
        .map(|b| (names[0].as_str(), 0, b.as_mut_slice()))
        .collect();
    assert_eq!(
        dir.read_ranges(&mut extra).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        dir.read_direct_ranges(&mut extra).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    // Single-file File::read_ranges and read_direct_ranges.
    let f = dir.open(&names[0]).unwrap();
    let mut fb0 = vec![0u8; block];
    let mut fb1 = vec![0u8; block];
    let mut freq: Vec<(u64, &mut [u8])> =
        vec![(0, fb0.as_mut_slice()), (block as u64, fb1.as_mut_slice())];
    let fres = f.read_ranges(&mut freq).unwrap();
    assert_eq!(*fres[0].as_ref().unwrap(), block);
    assert_eq!(*fres[1].as_ref().unwrap(), block);
    assert_eq!(fb0, contents[0][..block]);
    assert_eq!(fb1, contents[0][block..]);

    let mut db0 = vec![0u8; block];
    let mut db1 = vec![0u8; 300];
    let mut dreq: Vec<(u64, &mut [u8])> = vec![(0, db0.as_mut_slice()), (17, db1.as_mut_slice())];
    let direct_supported = f.direct_read_align().is_ok();
    let dres = f.read_direct_ranges(&mut dreq).unwrap();
    assert_eq!(dres.len(), 2);
    if direct_supported {
        assert_eq!(*dres[0].as_ref().unwrap(), block);
        assert_eq!(*dres[1].as_ref().unwrap(), 300);
        assert_eq!(db0, contents[0][..block]);
        assert_eq!(db1, contents[0][17..317]);
    } else {
        assert_eq!(
            dres[0].as_ref().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            dres[1].as_ref().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
