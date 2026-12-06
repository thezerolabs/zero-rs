//! Catching up while the group stays under a steady load: a backup that
//! needs a snapshot from its primary while commands keep coming, every
//! standby saving snapshots and every log released behind them as a runtime
//! does it, each store keeping its two newest snapshots as the file store
//! does. What each run measured is said with each failure.

mod support;

use std::fmt;

use support::{Group, Store};
use zero_rs_cluster::Config;
use zr_core::Lsn;

/// The snapshots each store keeps, the newest.
const KEPT: usize = 2;

/// The positions a standby lets pass between two snapshots.
const EVERY: u64 = 16;

/// The steps between two commands: the steady load. A command is one batch
/// of one record, so a log holds as many batches as positions.
const PERIOD: usize = 4;

/// The most steps a group is given to settle once its load has stopped.
const SETTLE: usize = 20_000;

/// The snapshot a standby would save at `lsn`: `len` bytes, different at
/// every position.
fn state_at(lsn: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|k| (k ^ lsn.wrapping_mul(31)) as u8)
        .collect()
}

/// What a runtime does for each replica on every turn. While `saving`, its
/// standby saves a snapshot once the log can be read `EVERY` positions past
/// its newest. The replica is told of the newest, and its log is released
/// behind the snapshot before the newest, so that each of the two newest
/// snapshots is followed by the log.
fn standbys(g: &mut Group, state: usize, saving: bool) {
    for i in 0..g.nodes.len() {
        let Some(at) = g.nodes[i].replica.as_ref().map(|r| r.readable().0) else {
            continue;
        };
        let store = &mut g.nodes[i].store;
        let newest = store.snapshots.keys().next_back().copied().unwrap_or(0);
        if saving && at >= newest + EVERY {
            store.save_snapshot(at, &state_at(at, state));
        }
        let mut held = store.snapshots.keys().rev().copied();
        let newest = held.next().unwrap_or(0);
        let older = held.next().unwrap_or(0);
        g.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(newest));
            r.release(now, Lsn(older), out);
        });
    }
}

/// What a run measured, from when its backup was back.
#[derive(Default)]
struct Run {
    /// The commands offered to the primary.
    offered: usize,
    /// How many of them it refused, and the first and the last of those.
    refused: usize,
    first_refused: Option<usize>,
    last_refused: Option<usize>,
    /// The command after which the backup first held its primary's log.
    in_line_after: Option<usize>,
    /// Whether it held it after the last command.
    in_line_at_the_end: bool,
    /// The snapshots the backup installed, and the transfers it began again.
    installed: u64,
    restarted: u64,
    /// The steps from the last command until the group had settled.
    settled_after: Option<usize>,
    /// The most positions any log held.
    longest: u64,
    /// The most batches any replica kept after the position it held its
    /// log for a peer at, at the end of a step.
    kept: u64,
    /// The holds on a log for a peer that gave way at their bound, at every
    /// replica.
    yielded: u64,
}

impl fmt::Display for Run {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "of {} commands {} were refused",
            self.offered, self.refused
        )?;
        if let (Some(first), Some(last)) = (self.first_refused, self.last_refused) {
            if last - first + 1 == self.refused {
                write!(f, " (every one from {first} to {last})")?;
            } else {
                write!(f, " (the first {first}, the last {last})")?;
            }
        }
        match self.in_line_after {
            Some(k) => write!(f, "; the backup held its primary's log after command {k}")?,
            None => write!(
                f,
                "; the backup never held its primary's log under the load"
            )?,
        }
        if self.in_line_after.is_some() && !self.in_line_at_the_end {
            write!(f, " and no longer after the last")?;
        }
        write!(
            f,
            "; it installed {} snapshots and began {} transfers again",
            self.installed, self.restarted
        )?;
        match self.settled_after {
            Some(steps) => write!(
                f,
                "; the group settled {steps} steps after the last command"
            )?,
            None => write!(
                f,
                "; the group did not settle in {SETTLE} steps without load"
            )?,
        }
        write!(f, "; the longest log held {} positions", self.longest)?;
        write!(
            f,
            "; a hold kept at most {} batches, and {} gave way",
            self.kept, self.yielded
        )
    }
}

/// Offers command `k` to the primary, then lets `PERIOD` steps pass, the
/// standbys at work after each.
fn turn(g: &mut Group, state: usize, saving: bool, k: usize, run: &mut Run) {
    run.offered += 1;
    let payload = format!("command {k}");
    let taken = g
        .primary()
        .is_some_and(|p| g.submit(p, &[payload.as_bytes()]).is_ok());
    if !taken {
        run.refused += 1;
        run.first_refused.get_or_insert(k);
        run.last_refused = Some(k);
    }
    for _ in 0..PERIOD {
        g.step();
        standbys(g, state, saving);
        measure(g, run);
    }
}

/// Measures the logs at the end of a step.
fn measure(g: &Group, run: &mut Run) {
    for (_, r) in g.up() {
        run.longest = run.longest.max(r.head().0 - r.base().0);
        for (_, need) in r.holds() {
            run.kept = run.kept.max(r.head().0 - need.0);
        }
    }
}

/// What happens to the backup before the load that is measured.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Away {
    /// It stays up throughout.
    Never,
    /// It is down while its peers take enough commands to release their
    /// logs past the end of its own, and comes back.
    Down,
    /// Once its peers have released their logs past where they began, it
    /// loses its disk and is back within half of a standby's interval.
    LostDisk,
}

/// Whether backup `b` holds its primary's log, but for a batch on its way.
fn in_line(g: &Group, b: usize) -> bool {
    let Some(p) = g.primary() else {
        return false;
    };
    let r = g.replica(b);
    r.settled() && !r.receiving() && r.head().0 + 1 >= g.replica(p).head().0
}

/// A group of three under a steady load, with snapshots of `state` bytes.
/// A backup is first away as `away` says while its peers take enough
/// commands to release their logs past where they began. Then `commands`
/// commands are offered, one every `PERIOD` steps, the standbys saving
/// snapshots as before if `saving`, and after the last the group is left to
/// settle. Returns what was measured from when the backup was back.
fn under_load(
    seed: u64,
    tune: impl Fn(&mut Config) + 'static,
    state: usize,
    commands: usize,
    saving: bool,
    away: Away,
) -> Run {
    let mut g = Group::tuned(3, seed, tune);
    for node in &mut g.nodes {
        node.store.keep = Some(KEPT);
    }
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let end = g.replica(b).head();
    if away == Away::Down {
        g.crash(b);
    }
    let mut before = Run::default();
    for k in 0..3 * EVERY as usize {
        turn(&mut g, state, true, k, &mut before);
    }
    assert_eq!(before.refused, 0, "before the backup was back, {before}");
    assert!(
        g.up().all(|(_, r)| r.base() > end),
        "the logs were released past where the backup's ended"
    );
    match away {
        Away::Never => {}
        Away::Down => g.start(b),
        Away::LostDisk => {
            g.crash(b);
            g.nodes[b].store = Store {
                keep: Some(KEPT),
                ..Store::default()
            };
            let mut gone = Run::default();
            for k in 0..EVERY as usize / 2 {
                turn(&mut g, state, true, k, &mut gone);
            }
            assert_eq!(gone.refused, 0, "while the backup was down, {gone}");
            g.start(b);
        }
    }
    let mut run = Run::default();
    for k in 0..commands {
        turn(&mut g, state, saving, k, &mut run);
        run.in_line_at_the_end = in_line(&g, b);
        if run.in_line_at_the_end && run.in_line_after.is_none() {
            run.in_line_after = Some(k);
        }
    }
    for step in 0..SETTLE {
        if g.settled() {
            run.settled_after = Some(step);
            break;
        }
        g.step();
        standbys(&mut g, state, saving);
        measure(&g, &mut run);
    }
    run.installed = g.replica(b).counters().installed;
    run.restarted = g.replica(b).counters().transfers_restarted;
    run.yielded = g.up().map(|(_, r)| r.counters().holds_yielded).sum();
    run
}

/// A log with room for 4,096 batches, a snapshot sent 16 bytes at a time
/// and one batch fetched at a time. A snapshot of 8,000 bytes then takes
/// the time of some 250 commands, far more than the two snapshots a log is
/// kept behind, and what was written meanwhile is fetched at about twice
/// the rate of the load.
fn slow_snapshot(c: &mut Config) {
    c.max_batches = 4096;
    c.snapshot_chunk = 16;
    c.snapshot_window = 1;
    c.fetch_window = 1;
}

#[test]
fn a_backup_that_needs_a_snapshot_under_a_steady_load_catches_up_through_one_transfer_where_the_log_has_room()
 {
    const STATE: usize = 8_000;
    const COMMANDS: usize = 1_200;
    // The same load with no newer snapshot saved once the backup is back,
    // so that its primary releases nothing more: the backup fetches faster
    // than the load writes, and the commands offered are enough.
    let quiet = under_load(61, slow_snapshot, STATE, COMMANDS, false, Away::Down);
    eprintln!("measured with no newer snapshot: {quiet}");
    assert!(
        quiet.refused == 0 && quiet.in_line_at_the_end && quiet.installed == 1,
        "with no newer snapshot, {quiet}"
    );
    // With snapshots saved as before. No log comes near the most it may
    // hold, so only its release can take from the backup what it has yet to
    // fetch.
    let run = under_load(61, slow_snapshot, STATE, COMMANDS, true, Away::Down);
    eprintln!("measured with a snapshot every {EVERY} positions: {run}");
    assert!(run.longest <= 1024, "{run}");
    assert_eq!(run.refused, 0, "{run}");
    assert!(
        run.in_line_at_the_end,
        "the backup did not catch up while the load lasted: {run}"
    );
    assert_eq!(
        (run.installed, run.restarted),
        (1, 0),
        "the backup was sent for a snapshot more than once: {run}"
    );
}

/// A log with room for 64 batches, four times what a standby lets pass
/// between two snapshots, and a snapshot sent 8 bytes at a time. A snapshot
/// of 4,000 bytes then takes the time of some 250 commands, several times
/// what the log has room for.
fn small_log(c: &mut Config) {
    c.max_batches = 64;
    c.pipeline = 4;
    c.snapshot_chunk = 8;
    c.snapshot_window = 1;
}

#[test]
fn a_snapshot_that_takes_longer_to_send_than_the_log_has_room_for_has_no_command_refused() {
    const STATE: usize = 4_000;
    const COMMANDS: usize = 500;
    // The same load with every replica in line: the log has room to spare.
    let whole = under_load(71, small_log, STATE, COMMANDS, true, Away::Never);
    eprintln!("measured with every replica in line: {whole}");
    assert!(
        whole.refused == 0 && whole.longest < 64,
        "with every replica in line, {whole}"
    );
    let run = under_load(71, small_log, STATE, COMMANDS, true, Away::Down);
    eprintln!("measured with a backup that needs a snapshot: {run}");
    assert!(run.longest <= 64, "{run}");
    assert_eq!(
        run.refused, 0,
        "the primary kept its log full for the snapshot it was sending: {run}"
    );
    // The hold on the source's log gave way where what it kept reached the
    // room the log has for it, and was counted.
    assert!(run.yielded > 0, "no hold gave way: {run}");
    // A backup that could not be brought in line under the load is counted,
    // and is in line once the load stops.
    assert!(run.in_line_at_the_end || run.restarted > 0, "{run}");
    assert!(run.settled_after.is_some(), "{run}");
}

#[test]
fn a_catch_up_ends_through_one_transfer_just_inside_the_room_and_gives_way_just_outside_it() {
    const STATE: usize = 8_000;
    const COMMANDS: usize = 1_200;
    // With the room the log has for a peer by default, measure the most
    // batches the catch-up made any replica keep.
    let wide = under_load(61, slow_snapshot, STATE, COMMANDS, true, Away::Down);
    eprintln!("measured with the room by default: {wide}");
    // A room of that many batches holds four windows of one, and leaves the
    // margin below what a peer asks for at two windows, as by default: the
    // runs below differ from this one only where a hold reaches the room.
    assert!(
        wide.kept >= 8,
        "no replica held its log for the backup: {wide}"
    );
    assert_eq!(
        (wide.installed, wide.restarted, wide.yielded),
        (1, 0, 0),
        "with the room by default, {wide}"
    );
    let kept = wide.kept as usize;
    // A room of one batch more than that: the same catch-up, through one
    // transfer.
    let inside = under_load(
        61,
        move |c: &mut Config| {
            slow_snapshot(c);
            c.catch_up_room = Some(kept + 1);
        },
        STATE,
        COMMANDS,
        true,
        Away::Down,
    );
    eprintln!("measured with a room of {}: {inside}", kept + 1);
    assert_eq!(inside.refused, 0, "{inside}");
    assert!(inside.in_line_at_the_end, "{inside}");
    assert_eq!(
        (inside.installed, inside.restarted, inside.yielded),
        (1, 0, 0),
        "just inside the room, {inside}"
    );
    // A room of exactly that: the hold gives way, and the log is released
    // past it; no command is refused for it.
    let outside = under_load(
        61,
        move |c: &mut Config| {
            slow_snapshot(c);
            c.catch_up_room = Some(kept);
        },
        STATE,
        COMMANDS,
        true,
        Away::Down,
    );
    eprintln!("measured with a room of {kept}: {outside}");
    assert_eq!(outside.refused, 0, "{outside}");
    assert!(outside.yielded > 0, "just outside the room, {outside}");
    assert!(outside.kept < kept as u64, "{outside}");
}

#[test]
fn a_member_that_lost_its_disk_under_load_with_release_every_turn_installs_once_and_loses_no_round()
{
    const STATE: usize = 8_000;
    const COMMANDS: usize = 1_200;
    // The member is back within half of a standby's interval, so the
    // snapshot it is sent was taken near what it last acknowledged: what it
    // acknowledged before it lost its disk must not keep the hold above the
    // base of the snapshot it now needs.
    let run = under_load(67, slow_snapshot, STATE, COMMANDS, true, Away::LostDisk);
    eprintln!("measured with a member that lost its disk: {run}");
    assert_eq!(run.refused, 0, "{run}");
    assert!(run.longest <= 1024, "{run}");
    assert!(
        run.in_line_at_the_end,
        "the member did not catch up while the load lasted: {run}"
    );
    assert_eq!(
        (run.installed, run.restarted, run.yielded),
        (1, 0, 0),
        "the member was sent for a snapshot more than once: {run}"
    );
}
