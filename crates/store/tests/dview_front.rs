//! The front of the view store larger than memory, over a store behind it
//! that is kept in memory: the conformance suite, and the front's own
//! rules.

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, MemBackDisk};
use zr_io::{SimClock, SimDisk};
use zr_testkit::stores::check_view_store;

const DIR: &str = "view";

fn open(disk: &SimDisk, back: &MemBackDisk, config: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open(disk.dir(DIR), config.clone(), back).expect("open")
}

#[test]
fn the_conformance_suite_passes_with_the_default_settings() {
    let disk = SimDisk::new(41, SimClock::new(0));
    let back = MemBackDisk::new();
    check_view_store(&mut || Box::new(open(&disk, &back, &DiskViewConfig::default())));
}

#[test]
fn the_conformance_suite_passes_with_a_crash_before_every_reopening() {
    let disk = SimDisk::new(42, SimClock::new(0));
    let back = MemBackDisk::new();
    check_view_store(&mut || {
        disk.crash();
        Box::new(open(&disk, &back, &DiskViewConfig::default()))
    });
    assert!(disk.stats().crashes >= 4);
}
