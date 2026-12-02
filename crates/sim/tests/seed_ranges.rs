//! The setting that skips the first seeds of every scenario, so that a run
//! too long for one go can be split into ranges that run one after another.
//!
//! The settings are read from the environment of the process, so each case
//! runs this file's printing test in a process of its own, with only the
//! settings it names.

mod common;

use std::process::Command;

/// The base of the scenario the seeds are taken from: that of the chaos of
/// a group of three in `cluster.rs`.
const BASE: u64 = 3_000_000;

/// The setting under test.
const SKIP: &str = "ZR_SIM_SKIP";

/// Says how many seeds the printing test asks for; ten if it is not set.
/// It is this file's own, and no scenario reads it.
const COUNT: &str = "SEED_RANGES_COUNT";

/// Prints the seeds a scenario and a soak would run, in the environment the
/// test runs in. The other tests run it in environments of their own.
#[test]
fn prints_the_seeds_it_would_run() {
    let count = std::env::var(COUNT)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(10);
    println!("seeds {:?}", common::seeds(BASE, count));
    println!("soak {:?}", common::soak_seeds(BASE, count));
}

/// What the printing test said, run with `vars` set and every other seed
/// setting unset: whether it passed, and all it printed.
fn run(vars: &[(&str, String)]) -> (bool, String) {
    let exe = std::env::current_exe().expect("a test knows where its program is");
    let mut command = Command::new(exe);
    command.args([
        "--exact",
        "prints_the_seeds_it_would_run",
        "--nocapture",
        "--test-threads=1",
    ]);
    for name in ["ZR_SIM_SEED", "ZR_SIM_SEEDS", "ZR_SIM_STEPS", SKIP, COUNT] {
        command.env_remove(name);
    }
    for (name, value) in vars {
        command.env(name, value);
    }
    let out = command.output().expect("the test program runs");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// The seeds on the line of `text` that holds `label`. The harness prints
/// the test's name before the first line the test prints, on the same
/// line, so the label is looked for anywhere in a line.
fn printed(text: &str, label: &str) -> Vec<u64> {
    let prefix = format!("{label} [");
    let line = text
        .lines()
        .find_map(|line| line.split_once(prefix.as_str()).map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("nothing was printed for {label}:\n{text}"));
    let list = line.trim_end_matches(']');
    if list.is_empty() {
        return Vec::new();
    }
    list.split(", ")
        .map(|seed| seed.parse().expect("a seed is a number"))
        .collect()
}

/// The seeds and the soak's seeds the printing test said, which must pass.
#[track_caller]
fn seeds_of(vars: &[(&str, String)]) -> (Vec<u64>, Vec<u64>) {
    let (passed, text) = run(vars);
    assert!(passed, "the printing test failed:\n{text}");
    (printed(&text, "seeds"), printed(&text, "soak"))
}

#[test]
fn without_the_setting_a_scenario_runs_the_seeds_from_its_base() {
    let (seeds, soak) = seeds_of(&[]);
    let from_base: Vec<u64> = (BASE..BASE + 10).collect();
    assert_eq!(seeds, from_base);
    assert_eq!(soak, from_base);
    let (_, soak) = seeds_of(&[("ZR_SIM_SEEDS", "4".to_string())]);
    assert_eq!(soak, from_base[..4]);
}

#[test]
fn ten_seeds_after_skipping_f_are_the_last_ten_of_f_and_ten() {
    for skip in [1u64, 7, 24, 5_000] {
        let (seeds, soak) = seeds_of(&[(SKIP, skip.to_string())]);
        let (all, all_soak) = seeds_of(&[(COUNT, (skip + 10).to_string())]);
        assert_eq!(seeds, all[all.len() - 10..], "skipping {skip}");
        assert_eq!(soak, all_soak[all_soak.len() - 10..], "skipping {skip}");
        assert_eq!(seeds, (BASE + skip..BASE + skip + 10).collect::<Vec<_>>());
        // The soak's count comes from its own setting, and the skip is
        // taken before it as well.
        let (_, soak) = seeds_of(&[(SKIP, skip.to_string()), ("ZR_SIM_SEEDS", "10".to_string())]);
        let (_, all_soak) = seeds_of(&[("ZR_SIM_SEEDS", (skip + 10).to_string())]);
        assert_eq!(soak, all_soak[all_soak.len() - 10..], "skipping {skip}");
    }
}

#[test]
fn a_skip_of_none_changes_nothing_and_one_seed_named_is_still_run_alone() {
    let (seeds, soak) = seeds_of(&[(SKIP, "0".to_string())]);
    assert_eq!(seeds, (BASE..BASE + 10).collect::<Vec<_>>());
    assert_eq!(soak, seeds);
    let (seeds, soak) = seeds_of(&[(SKIP, "7".to_string()), ("ZR_SIM_SEED", "42".to_string())]);
    assert_eq!(seeds, [42]);
    assert_eq!(soak, [42]);
}

#[test]
fn a_skip_that_is_not_a_number_is_refused_with_the_name_of_the_setting() {
    for value in ["ten", "", "-1", "5x", "1e3"] {
        let (passed, text) = run(&[(SKIP, value.to_string())]);
        assert!(!passed, "{SKIP}={value:?} was taken:\n{text}");
        assert!(
            text.contains(SKIP),
            "{SKIP}={value:?} was refused without its name:\n{text}"
        );
    }
}
