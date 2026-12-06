//! The heap allocations of the scrub of a blob store: none in a step that
//! goes on in the blob it is in, and a few in a step that begins a blob, for
//! its file, or that lists the next part of the store. Its read buffer is
//! made once, with the scrubber.
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only.

use zero_rs_blob::FileBlobStore;
use zr_base::alloc::Counting;
use zr_core::BlobStore;
use zr_io::{SimClock, SimDisk};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The blobs stored, each of [`CHUNKS`] chunks.
const BLOBS: u64 = 6;
const CHUNKS: u64 = 5;

#[test]
fn a_step_of_the_blob_scrub_allocates_nothing_unless_it_begins_a_blob() {
    let disk = SimDisk::new(11, SimClock::new(0));
    let mut store = FileBlobStore::new(disk.dir("blobs")).unwrap();
    for n in 0..BLOBS {
        let id = store.begin().unwrap();
        let mut content = vec![n as u8; (CHUNKS * 65536) as usize];
        content[..8].copy_from_slice(&n.to_le_bytes());
        store.write(id, &content).unwrap();
        store.finish(id).unwrap();
    }
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    for pass in 0..2 {
        let mut steps = 0u64;
        let mut allocating = 0u64;
        let mut total = 0u64;
        loop {
            ALLOCATOR.start_here();
            // One chunk a step.
            let step = scrub.step(1);
            let made = ALLOCATOR.stop();
            assert_eq!(step.damage, None);
            steps += 1;
            total += made;
            allocating += u64::from(made > 0);
            if step.passed {
                break;
            }
            assert!(steps < 10_000);
        }
        assert!(steps >= BLOBS * CHUNKS, "pass {pass}: {steps} steps");
        // A step that begins a blob, and the one that ends the pass after
        // listing the rest of the store.
        assert!(
            allocating <= BLOBS + 1,
            "pass {pass}: {allocating} of {steps} steps allocated, {total} in all"
        );
    }
}
