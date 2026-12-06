//! What a sync of a simulated directory costs: the changes since the last
//! one, not the names the directory holds. A log of a file per batch syncs
//! its directory on every append, on every replica of its group, so a sync
//! that copied every name made each append cost as much as the log was
//! long (D387).
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only.

use zero_rs_io::{SimClock, SimDisk};
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[test]
fn a_directory_sync_costs_what_changed_since_the_last_one_not_how_many_names_it_holds() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let dir = disk.dir("log");
    for i in 0..10_000u32 {
        drop(dir.create(&format!("{i:020}.batch")).unwrap());
    }
    dir.sync().unwrap();
    assert_eq!(disk.durable_names("log").len(), 10_000);

    let name = format!("{:020}.batch", 10_000);
    let file = dir.create(&name).unwrap();
    ALLOCATOR.start_here();
    dir.sync().unwrap();
    let made = ALLOCATOR.stop();
    drop(file);
    // Copying every name took one allocation for each, and more.
    assert!(made < 100, "{made} allocations for a sync of one new name");

    let names = disk.durable_names("log");
    assert_eq!(names.len(), 10_001);
    assert!(names.contains(&name), "the new name is durable");
}
