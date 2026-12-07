//! Mixed-version unknown-tag handling in [`ClusterWorld`].
//!
//! When [`ClusterConfig::mixed_versions`] is `false` (the default), an unknown
//! peer-protocol message tag records [`ClusterRule::Anomaly`]. When `true`,
//! unknown tags are dropped and counted in [`ClusterReport::unknown_tags`]
//! without recording an anomaly, while malformed frames of known tags still
//! break [`ClusterRule::Anomaly`].
#![forbid(unsafe_code)]

use bytes::Bytes;
use zero_rs_sim::{
    ClusterConfig, ClusterPlan, ClusterRule, ClusterWorld, NetFaults, SIM_CLUSTER, run_cluster,
};
use zr_cluster::Versions;
use zr_core::{Lsn, Nanos};

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 20_000 * MS;

/// Builds a well-formed peer-protocol header carrying an unassigned log tag
/// (`< 64`, outside `1..=max_tag`) so `Message::decode_at` returns
/// `DecodeError::UnknownTag(tag)`.
fn unknown_tag_frame(tag: u8, from: u16) -> Bytes {
    let mut buf = Vec::with_capacity(47);
    buf.push(tag);
    buf.extend_from_slice(&SIM_CLUSTER.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // partition 0
    buf.extend_from_slice(&from.to_le_bytes());
    buf.resize(47, 0);
    Bytes::from(buf)
}

/// Builds a truncated `Prepare` (tag 1) frame so `Message::decode_at` fails
/// with a framing error rather than `DecodeError::UnknownTag`.
fn truncated_prepare_frame(from: u16) -> Bytes {
    let mut buf = Vec::with_capacity(15);
    buf.push(1);
    buf.extend_from_slice(&SIM_CLUSTER.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&from.to_le_bytes());
    Bytes::from(buf)
}

fn started(seed: u64, mixed_versions: bool, versions: fn(u16) -> Versions) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.versions = versions;
    cfg.mixed_versions = mixed_versions;
    let mut world = ClusterWorld::new(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!("seed {seed}: group did not settle: {v}\n{}", world.tail(40));
    }
    world
}

#[track_caller]
fn until(world: &mut ClusterWorld, within: Nanos, done: impl Fn(&ClusterWorld) -> bool) {
    let end = world.now() + within;
    while !done(world) {
        assert!(
            world.now() < end,
            "seed {}: waited {} ms in vain\n{}",
            world.config().seed,
            within / MS,
            world.tail(40)
        );
        world.advance(MS);
    }
}

#[track_caller]
fn commit(world: &mut ClusterWorld, count: usize) {
    until(world, 5_000 * MS, |w| w.primary().is_some());
    let p = world.primary().unwrap();
    let mut last = Lsn(0);
    for _ in 0..count {
        last = world
            .write(p)
            .unwrap_or_else(|r| panic!("replica {p} refused write: {r:?}"));
        world.advance(MS);
    }
    until(world, 5_000 * MS, |w| {
        w.replica(p).is_some_and(|r| r.commit() >= last)
    });
}

fn default_released(_: u16) -> Versions {
    Versions::RELEASED
}

fn version_one_only(_: u16) -> Versions {
    Versions::new(1, 1).unwrap()
}

#[test]
fn unknown_tag_breaks_anomaly_when_mixed_versions_off() {
    let mut world = started(11, false, default_released);
    commit(&mut world, 3);

    world.hand_raw(1, 0, None, unknown_tag_frame(62, 0));
    world.settle(SETTLE).unwrap();

    let failure = world
        .check()
        .expect_err("unknown tag must break Anomaly when mixed_versions is false");
    assert!(
        failure.breaks(ClusterRule::Anomaly),
        "expected Anomaly violation: {failure}"
    );
    assert_eq!(world.report().unknown_tags, 0);
}

#[test]
fn unknown_tag_counted_without_anomaly_when_mixed_versions_on() {
    // 1. Unassigned future log tags (62, 63) at the current released version.
    let mut world = started(12, true, default_released);
    commit(&mut world, 3);
    world.hand_raw(1, 0, None, unknown_tag_frame(62, 0));
    world.hand_raw(2, 0, None, unknown_tag_frame(63, 0));
    commit(&mut world, 3);
    world.settle(SETTLE).unwrap();

    let report = world
        .check()
        .unwrap_or_else(|f| panic!("mixed_versions should ignore unknown tags: {f}"));
    assert_eq!(report.unknown_tags, 2);

    // 2. Version-2-only tag 17 (Epoch) received by a version-1 replica.
    let mut v1_world = started(13, true, version_one_only);
    commit(&mut v1_world, 2);
    v1_world.hand_raw(1, 0, Some(1), unknown_tag_frame(17, 0));
    commit(&mut v1_world, 2);
    v1_world.settle(SETTLE).unwrap();

    let v1_report = v1_world
        .check()
        .unwrap_or_else(|f| panic!("v1 replica in mixed_versions should ignore v2 tag: {f}"));
    assert_eq!(v1_report.unknown_tags, 1);
}

#[test]
fn malformed_frame_still_breaks_anomaly_when_mixed_versions_on() {
    let mut world = started(14, true, default_released);
    commit(&mut world, 2);

    world.hand_raw(1, 0, None, truncated_prepare_frame(0));
    world.settle(SETTLE).unwrap();

    let failure = world
        .check()
        .expect_err("truncated known-tag frame must still break Anomaly");
    assert!(
        failure.breaks(ClusterRule::Anomaly),
        "expected Anomaly violation: {failure}"
    );
    assert_eq!(world.report().unknown_tags, 0);
}

#[test]
fn mixed_versions_flag_preserves_bit_exact_digest_when_no_unknown_tags() {
    let cfg_off = ClusterConfig::new(42, 3);
    assert!(!cfg_off.mixed_versions);
    let mut cfg_on = ClusterConfig::new(42, 3);
    cfg_on.mixed_versions = true;

    let plan = ClusterPlan::calm(200);
    let r_off = run_cluster(cfg_off, &plan).unwrap_or_else(|f| panic!("{f}"));
    let r_on = run_cluster(cfg_on, &plan).unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(r_off.digest, r_on.digest);
    assert_eq!(r_off, r_on);
    assert_eq!(r_off.unknown_tags, 0);
}

#[test]
fn rolling_mixed_version_upgrade_ignores_future_tags_and_commits_cleanly() {
    let old = Versions::RELEASED.highest();
    let new = Versions::rehearse();
    let mut world = started(15, true, default_released);
    commit(&mut world, 4);

    let mut injected = 0u64;
    for range in [
        Versions::new(old, new).unwrap(),
        Versions::new(new, new).unwrap(),
    ] {
        for i in 0..3usize {
            world.kill(i);
            commit(&mut world, 3);
            world.set_versions(i, range);
            world.restart(i);
            let peer = (i + 1) % 3;
            world.hand_raw(peer, i as u16, None, unknown_tag_frame(62, i as u16));
            injected += 1;
            commit(&mut world, 3);
        }
    }
    world.settle(SETTLE).unwrap();
    let report = world.check().unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(report.unknown_tags, injected);
    assert_eq!(report.versions_refused, 0);
}
