//! The view stores that wrap another hand on every method of `ViewStore`.
//!
//! A wrapper that left out a method with a default body would quietly put
//! the default in place of the wrapped store's own version: one that left
//! out `submit` would commit every batch and wait for it, and turn the
//! store's writing in the background off. The compiler cannot see that, so
//! this compares the trait's source with each wrapper's.

/// The source of the `ViewStore` trait, when this crate is built in its
/// workspace.
const TRAIT_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/src/store.rs");

/// The source of this crate's wrappers.
const STORES_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/stores.rs");

/// The source of the benchmark's wrapper, which times what it hands on.
const BENCH_SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bench/src/view.rs");

/// The names of the methods written between the line that starts with
/// `opening` and the next line that is a closing brace alone.
fn methods(source: &str, opening: &str) -> Vec<String> {
    let mut names: Vec<String> = source
        .lines()
        .skip_while(|line| !line.starts_with(opening))
        .skip(1)
        .take_while(|line| *line != "}")
        .filter_map(|line| line.strip_prefix("    fn "))
        .filter_map(|rest| rest.split(['(', '<']).next())
        .map(str::to_string)
        .collect();
    names.sort();
    names
}

#[test]
fn every_method_of_the_view_store_trait_is_handed_on_by_each_wrapper() {
    // Outside the workspace the trait's source is not beside this crate,
    // and there is nothing to compare.
    let Ok(trait_source) = std::fs::read_to_string(TRAIT_SOURCE) else {
        return;
    };
    let declared = methods(&trait_source, "pub trait ViewStore");
    for name in [
        "checkpoint",
        "commit",
        "submit",
        "poll_durable",
        "wait_durable",
        "reader",
        "commit_count",
        "commit_if_count",
        "submit_if_count",
        "set_catching_up",
    ] {
        assert!(
            declared.iter().any(|have| have == name),
            "the trait's methods were not found: {declared:?}"
        );
    }
    let stores = std::fs::read_to_string(STORES_SOURCE).expect("this crate's source");
    let bench = std::fs::read_to_string(BENCH_SOURCE).expect("the benchmark's source");
    for (source, opening) in [
        (&stores, "impl ViewStore for Agreed"),
        (&stores, "impl ViewStore for CommitHook"),
        (&bench, "impl ViewStore for Timed"),
    ] {
        assert_eq!(
            methods(source, opening),
            declared,
            "{opening}: a wrapper must hand on exactly the methods the trait declares"
        );
    }
}

#[test]
fn the_method_list_reader_reads_what_it_should() {
    let source = "\
pub trait Other {
    fn not_this(&self);
}

pub trait ViewStore: Send {
    /// Documented.
    fn first(&self) -> u8;
    fn second<T>(&self, value: T) {
        fn_like(value);
    }
    fn third(
        &self,
    );
}

fn outside() {}
";
    assert_eq!(
        methods(source, "pub trait ViewStore"),
        vec!["first", "second", "third"]
    );
    assert!(methods(source, "pub trait Missing").is_empty());
}
