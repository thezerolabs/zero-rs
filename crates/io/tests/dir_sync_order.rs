//! What a sync of a simulated directory makes durable: every change to its
//! names since the last sync, in the order they were made, so that the
//! durable names are the current ones, as when a sync copied them all
//! (DX0586).

use zero_rs_io::{SimClock, SimDisk};

#[test]
fn a_directory_sync_makes_every_change_since_the_last_one_durable_in_the_order_they_were_made() {
    let disk = SimDisk::new(3, SimClock::new(0));
    let dir = disk.dir("log");
    // A small generator of its own, so that the mix is the same on every
    // run: creates, renames onto free names and onto taken ones, and
    // removes, among few names so that they meet often.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut syncs = 0;
    for round in 0..5_000 {
        let names = dir.list().unwrap();
        let name = format!("{:04}", next(48));
        let taken = names.contains(&name);
        match next(4) {
            0 | 1 if !taken => drop(dir.create(&name).unwrap()),
            2 if taken => dir.remove(&name).unwrap(),
            3 if taken => dir.rename(&name, &format!("{:04}", next(48))).unwrap(),
            _ => {}
        }
        if next(6) == 0 {
            dir.sync().unwrap();
            syncs += 1;
            assert_eq!(
                disk.durable_names("log"),
                dir.list().unwrap(),
                "after round {round}, a sync makes the names durable as they stand"
            );
        }
    }
    assert!(syncs > 500);
    dir.sync().unwrap();
    let listed = dir.list().unwrap();
    assert!(!listed.is_empty());
    disk.crash();
    assert_eq!(disk.dir("log").list().unwrap(), listed);
}
