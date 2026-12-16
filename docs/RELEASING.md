# Releasing

What must hold before a release is tagged, beyond a green build and test
run on every platform the release names.

## The versions of the peer protocol

The peer protocol, the messages replicas send each other, is versioned on
its own (WIRE.md, section 11). Before a release is tagged:

1. `Versions::RELEASED` in `crates/cluster/src/message.rs` names the
   versions the release speaks unless told otherwise. Before 0.3.0 is
   tagged it is versions 2 to 2: version 2 is the first that changes a
   message, and a node of 0.3.0 speaks it alone, since no node before it
   says a hello (WIRE.md, section 11.4, rule 7). A later release that adds
   a version keeps the one before it in `RELEASED` (rule 3).
2. Every version in `Versions::KNOWN` has a test in `message.rs` that
   writes out the bytes of every message at that version, as version 1
   has, and no release changes those bytes (rule 1). A message that needs
   other bytes comes as a new version.
3. The version made up for tests, `Versions::rehearse`, is one past the
   newest, and no release speaks it.

## RDMA by default

RDMA peer links are off unless the operator opts in (D591). A release that
makes `RdmaMode::Auto` the default again must name a recorded run of
`crates/io/tests/rdma_device.rs` with `ZR_RDMA_DEVICE=required` on an
InfiniBand or RoCE card, as well as on SoftRoCE (issue #160). Until such a
run exists, the default stays `RdmaMode::Off`.

## Fuzz targets

Every fuzz target in `fuzz/fuzz_targets/` is seed-checked by `./scripts/gate.sh
fuzz` (`scripts/fuzz.sh check`) and named in `docs/DECISIONS.md`. Before a
release claims in `README.md` that all fuzz targets are verified past `N`
inputs (for example, `1,000,000`), `scripts/fuzz.sh run all <seconds> <N>` must
pass at the release candidate commit and a per-target table recording inputs,
elapsed seconds, and commit SHA for every target must be logged in
`docs/DECISIONS.md`. `scripts/readme-check.py` enforces both the target count
and the recorded-table requirement.

## The README

README.md is the `zero-rs` crate's README on crates.io and docs.rs as well
as the repository's on GitHub. The commit that moves the workspace to a new
version also:

1. says "Version <v> is the current release." in its Status section, and
   puts the release first in the list under it, with a line on what it
   brought and what an upgrade from the release before needs;
2. moves every `zero-rs` dependency line in it to the new `<major>.<minor>`;
3. in its Performance section, names the measured commit, date, and
   closed-loop clock placement for the summary table, and either updates the
   table to a commit at or after the previous release tag (measured with the
   current pre-hand-over clock) or states explicitly that the current release
   series has not yet been measured on quiet reference hardware.

Its links stay absolute: crates.io resolves a relative link against
`crates/zero-rs/`, where none of the files it names are. The gate's readme
step (`scripts/readme-check.py`) fails on a README that names another
version, asks for another `<major>.<minor>`, has a relative link, or links
to a file of this repository that is not there.

A crate's README on crates.io is the one it was published with, so a fix
here reaches crates.io with the next release. The README published with
0.4.0 and earlier had relative links; so that they still lead somewhere,
`crates/zero-rs/` holds a pointer at each path they resolve to:
`CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/*.md` and
`crates/zero-rs/examples/counter.rs`. They stay as long as those versions
are on crates.io, and `exclude` in `crates/zero-rs/Cargo.toml` keeps them
out of the crate.
