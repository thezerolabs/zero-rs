//! The fuzz targets of zero-rs, and what they share (D459).
//!
//! Each target is a module of [`targets`] with two functions: `run`, which
//! takes one input, and `seeds`, which gives the inputs its corpus starts
//! from, built from the inputs of the crates' own tests. The binaries in
//! `fuzz_targets/` hand libFuzzer's inputs to `run`, and `examples/seeds.rs`
//! writes the seeds out. `scripts/fuzz.sh` builds and runs them.
//!
//! A target fails an input by panicking. Besides the panics of the code
//! under test, the targets check what the code promises and they can see:
//! that what is decoded encodes back to the same thing, that bytes a
//! connection holds for its client go back to the server's budget once the
//! connection is closed, that the subscriptions the native carrier, the
//! gateway and the backend count for a connection agree, and that the work
//! an input causes stays within a bound that grows with the input
//! ([`work`]).

#![forbid(unsafe_code)]

pub mod edge;
pub mod input;
pub mod targets;
pub mod values;
pub mod web;
pub mod work;

/// A fuzz target: its binary's name and its two functions.
#[derive(Copy, Clone, Debug)]
pub struct Target {
    /// The name of the binary, and of the directories of its corpus.
    pub name: &'static str,
    /// Runs one input.
    pub run: fn(&[u8]),
    /// The inputs its corpus starts from.
    pub seeds: fn() -> Vec<Vec<u8>>,
}

/// Every target.
pub const TARGETS: &[Target] = &[
    Target {
        name: "fuzz_gateway_codec",
        run: targets::gateway_codec::run,
        seeds: targets::gateway_codec::seeds,
    },
    Target {
        name: "fuzz_hcodec",
        run: targets::hcodec::run,
        seeds: targets::hcodec::seeds,
    },
    Target {
        name: "fuzz_wire_frame",
        run: targets::wire::run,
        seeds: targets::wire::seeds,
    },
    Target {
        name: "fuzz_h1",
        run: targets::h1::run,
        seeds: targets::h1::seeds,
    },
    Target {
        name: "fuzz_ws",
        run: targets::ws::run,
        seeds: targets::ws::seeds,
    },
    Target {
        name: "fuzz_h2",
        run: targets::h2::run,
        seeds: targets::h2::seeds,
    },
    Target {
        name: "fuzz_h3",
        run: targets::h3::run,
        seeds: targets::h3::seeds,
    },
    Target {
        name: "fuzz_mqtt",
        run: targets::mqtt::run,
        seeds: targets::mqtt::seeds,
    },
    Target {
        name: "fuzz_smtp",
        run: targets::smtp::run,
        seeds: targets::smtp::seeds,
    },
    Target {
        name: "fuzz_jmap",
        run: targets::jmap::run,
        seeds: targets::jmap::seeds,
    },
    Target {
        name: "fuzz_record_wal",
        run: targets::record_wal::run,
        seeds: targets::record_wal::seeds,
    },
    Target {
        name: "fuzz_snapshot_blob",
        run: targets::snapshot_blob::run,
        seeds: targets::snapshot_blob::seeds,
    },
    Target {
        name: "fuzz_replica_segment",
        run: targets::replica_segment::run,
        seeds: targets::replica_segment::seeds,
    },
];
