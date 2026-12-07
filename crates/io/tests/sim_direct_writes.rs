//! What a write that fails leaves behind on a simulated disk whose files
//! write past the cache: whole blocks, as the device takes them, when the
//! write was of whole blocks. A sector that such a write covers only in
//! part would be one a crash can leave as noise, with what else it holds,
//! and no device is handed part of a block.

use zero_rs_io::{SimClock, SimDisk};

/// Writes `len` bytes of 8 at `offset` over a durable file of 7s, with the
/// write made to fail, and returns how many of them the file took.
fn taken_of_a_failed_write(seed: u64, align: usize, offset: usize, len: usize) -> usize {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_direct_align(align);
    let dir = disk.dir("log");
    let mut file = dir.create("a").unwrap();
    assert_eq!(file.direct_align(), align);
    file.write_at(0, &[7; 32_768]).unwrap();
    file.sync().unwrap();
    disk.fail_next_writes(1);
    assert!(file.write_at(offset as u64, &vec![8; len]).is_err());
    let left = disk.read_file("log", "a").unwrap();
    let taken = left.iter().filter(|byte| **byte == 8).count();
    // What was taken is the first part of the write.
    assert!(left[offset..offset + taken].iter().all(|byte| *byte == 8));
    taken
}

#[test]
fn a_failed_write_of_whole_blocks_past_the_cache_leaves_whole_blocks() {
    for align in [512, 4096] {
        let mut blocks = std::collections::BTreeSet::new();
        for seed in 0..60 {
            let taken = taken_of_a_failed_write(seed, align, align, 4 * align);
            assert_eq!(
                taken % align,
                0,
                "seed {seed}: {taken} bytes were taken of a write in blocks of {align}"
            );
            blocks.insert(taken / align);
        }
        assert!(
            blocks.len() >= 4,
            "the write stopped only after {blocks:?} blocks"
        );
    }
}

#[test]
fn a_failed_write_that_is_not_of_whole_blocks_can_stop_at_any_byte() {
    // Through the cache, and past it when the write does not start or end
    // at a block: a short write.
    for (align, offset, len) in [(1, 512, 2048), (512, 512, 2000), (512, 500, 2048)] {
        let within = (0..60)
            .filter(|seed| !taken_of_a_failed_write(*seed, align, offset, len).is_multiple_of(512))
            .count();
        assert!(
            within >= 40,
            "alignment {align}, {len} bytes at {offset}: {within} of 60 writes stopped inside a sector"
        );
    }
}
