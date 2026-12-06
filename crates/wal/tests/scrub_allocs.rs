//! The heap allocations of the scrub of a log: none in a step that goes on
//! in the segment it is in, and a few in a step that begins a segment, for
//! the segment's file. Its read buffer is made once, with the scrubber.
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only.

use zr_base::alloc::Counting;
use zr_core::{Log, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The most allocations a step that begins a segment may make: what it made
/// when the count was first taken, with room for the file handles of other
/// platforms.
const PER_SEGMENT: u64 = 16;

#[test]
fn a_step_of_the_scrub_allocates_nothing_unless_it_begins_a_segment() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(9, clock.clone());
    let mut wal = Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: 1 << 20,
            ..WalConfig::default()
        },
    )
    .unwrap();
    let mut n = 0u8;
    while wal.segments() < 5 {
        n = n.wrapping_add(1);
        let mut r = Records::new();
        for _ in 0..8 {
            r.push(&[n; 4000]);
        }
        wal.begin_append(&r).unwrap();
        while wal.poll_append().is_none() {
            clock.advance(25_000);
        }
    }
    let sealed = wal.segments() as u64 - 1;
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    for pass in 0..2 {
        let mut steps = 0u64;
        let mut allocating = 0u64;
        let mut total = 0u64;
        loop {
            ALLOCATOR.start_here();
            let step = scrub.step(16 << 10);
            let made = ALLOCATOR.stop();
            assert_eq!(step.damage, None);
            assert!(
                made <= PER_SEGMENT,
                "pass {pass}: {made} allocations in one step"
            );
            steps += 1;
            total += made;
            allocating += u64::from(made > 0);
            if step.passed {
                break;
            }
            assert!(steps < 10_000);
        }
        // Many steps to a segment, and only those that began one allocated.
        assert!(steps > 16 * sealed, "pass {pass}: {steps} steps");
        assert!(
            allocating <= sealed + 1,
            "pass {pass}: {allocating} of {steps} steps allocated, {total} in all"
        );
    }
}
