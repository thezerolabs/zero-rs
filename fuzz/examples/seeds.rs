//! Writes the seed corpus of every fuzz target, or of the targets named,
//! into a directory: `seeds <dir> [<target>...]` makes `<dir>/<target>/`
//! and writes each seed there as `seed-NNN`.
//!
//! The seeds are built from the inputs of the crates' own tests, with the
//! crates' own encoders where there is one, so that they follow the formats
//! when those change. `fuzz/corpus/` holds what this wrote last.

#![forbid(unsafe_code)]

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(dir) = args.next().map(PathBuf::from) else {
        eprintln!("usage: seeds <dir> [<target>...]");
        std::process::exit(2);
    };
    let wanted: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    for target in zr_fuzz::TARGETS {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == target.name) {
            continue;
        }
        let out = dir.join(target.name);
        std::fs::create_dir_all(&out).expect("the corpus directory can be made");
        let seeds = (target.seeds)();
        for (i, seed) in seeds.iter().enumerate() {
            // Each seed must run clean before it is kept.
            (target.run)(seed);
            std::fs::write(out.join(format!("seed-{i:03}")), seed).expect("a seed can be written");
        }
        println!("{}: {} seeds", target.name, seeds.len());
    }
}
