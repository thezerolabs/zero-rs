//! Every log outside the tests either holds its records itself or wraps
//! another log and hands it every method of the trait. Outside the tests
//! means at the top level of a source outside a folder of tests: a log in
//! a module of tests within a source, such as the tap's own, is passed over.
//!
//! A wrapper that leaves out a method of `Log` with a default body quietly
//! gives the default in place of what the log it wraps would give: a log of
//! two points looks like one of one, and the scrubber of the log, or the
//! damage its open kept, is not seen at all. The compiler cannot see that,
//! so these tests compare the sources. Outside the workspace the trait's
//! source is not beside this crate, and there is nothing to compare.

use std::path::{Path, PathBuf};

/// The root of the workspace, when this crate is built in it.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// The source of the `Log` trait, in the workspace.
const LOG_SOURCE: &str = "crates/core/src/log.rs";

/// The folders of the workspace's packages.
const PACKAGES: [&str; 4] = ["crates", "ext", "protocols", "bench"];

/// The logs outside the tests that wrap another log: each by its name, its
/// source in the workspace, and the line its implementation of `Log` opens
/// with.
const WRAPPERS: [(&str, &str, &str); 1] = [("Tap", "crates/sim/src/tap.rs", "impl Log for Tap {")];

/// The logs outside the tests that hold their records themselves and wrap
/// no other log.
const OWN: [&str; 4] = ["DiscardLog", "MemLog", "ReplicatedLog", "Wal"];

/// The methods written between the line that starts with `opening` and the
/// next line that is a closing brace alone, by name, each with its lines
/// from its name to the next method.
fn methods(source: &str, opening: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let lines = source
        .lines()
        .skip_while(|line| !line.starts_with(opening))
        .skip(1)
        .take_while(|line| *line != "}");
    for line in lines {
        if let Some(rest) = line.strip_prefix("    fn ") {
            let name = rest.split(['(', '<']).next().unwrap_or(rest);
            found.push((name.to_string(), rest.to_string()));
        } else if let Some((_, body)) = found.last_mut() {
            body.push('\n');
            body.push_str(line);
        }
    }
    found.sort();
    found
}

fn names(methods: &[(String, String)]) -> Vec<&str> {
    methods.iter().map(|(name, _)| name.as_str()).collect()
}

/// The types `source` implements `Log` for at its top level, in the order
/// it does.
fn implemented(source: &str) -> Vec<String> {
    let mut types = Vec::new();
    for line in source.lines() {
        if !line.starts_with("impl") {
            continue;
        }
        let Some(at) = line.find("Log for ") else {
            continue;
        };
        if !line[..at].ends_with([' ', ':']) {
            continue;
        }
        let rest = &line[at + "Log for ".len()..];
        types.push(
            rest.split([' ', '<', '{'])
                .next()
                .unwrap_or(rest)
                .to_string(),
        );
    }
    types
}

/// The Rust sources under `dir`, outside the folders of tests and of
/// build output.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if name != "tests" && name != "target" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_wrapper_of_a_log_hands_the_log_it_wraps_every_method_of_the_trait() {
    let root = Path::new(WORKSPACE);
    let Ok(trait_source) = std::fs::read_to_string(root.join(LOG_SOURCE)) else {
        return;
    };
    let declared = methods(&trait_source, "pub trait Log:");
    for name in [
        "last",
        "begin_append",
        "replay",
        "scrubber",
        "damage_at_open",
    ] {
        assert!(
            names(&declared).contains(&name),
            "the trait's methods were not found: {:?}",
            names(&declared)
        );
    }
    for (wrapper, file, opening) in WRAPPERS {
        let source = std::fs::read_to_string(root.join(file)).unwrap();
        let forwarded = methods(&source, opening);
        assert_eq!(
            names(&forwarded),
            names(&declared),
            "{wrapper} must hand on exactly the methods the trait declares"
        );
        for (name, body) in &forwarded {
            assert!(
                body.contains(&format!("inner.{name}(")),
                "{wrapper}'s {name} does not call the log it wraps:\n{body}"
            );
        }
    }
}

#[test]
fn every_log_outside_the_tests_keeps_its_own_records_or_wraps_one_and_hands_it_everything() {
    let root = Path::new(WORKSPACE);
    if !root.join(LOG_SOURCE).is_file() {
        return;
    }
    let mut files = Vec::new();
    for packages in PACKAGES {
        sources(&root.join(packages), &mut files);
    }
    let mut logs = Vec::new();
    for file in &files {
        logs.extend(implemented(&std::fs::read_to_string(file).unwrap()));
    }
    logs.sort();
    let mut known: Vec<&str> = OWN
        .into_iter()
        .chain(WRAPPERS.map(|(name, _, _)| name))
        .collect();
    known.sort();
    assert_eq!(
        logs, known,
        "a new log that wraps another goes among the wrappers, and hands on every method of \
         the trait; one that holds its records itself goes among the others"
    );
}

#[test]
fn the_readers_of_the_sources_read_what_they_should() {
    let source = "\
pub trait Other {
    fn not_this(&self);
}

pub trait Log: Send {
    /// Documented.
    fn first(&self) -> u8;
    fn second<T>(&self, value: T) {
        self.inner.second(value);
    }
    fn third(
        &self,
    );
}

impl Log for Plain {
}
impl<L: Log> Log for Wrapping<L> {
}
impl zr_core::Log for Named {
}
impl LogReader for Reading {
}
impl BackLog for Queue {
}
    impl Log for Inner {
    }
";
    let found = methods(source, "pub trait Log:");
    assert_eq!(names(&found), vec!["first", "second", "third"]);
    assert_eq!(found[0].1, "first(&self) -> u8;");
    assert!(found[1].1.contains("self.inner.second(value);"));
    assert!(!found[2].1.contains("inner"));
    assert!(methods(source, "pub trait Missing").is_empty());
    assert_eq!(implemented(source), vec!["Plain", "Wrapping", "Named"]);
}
