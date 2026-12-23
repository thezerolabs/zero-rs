# Releasing

What must hold before a release is tagged, beyond a green build and test
run on every platform the release names, and the steps that publish it.

## Release procedure

The workspace is 32 crates published together at one version, each
requiring its siblings at that exact version (`[workspace.dependencies]`).
A release is made from one commit on `develop`, and every step below is run
on that exact commit.

1. **Version commit.** Move `[workspace.package] version` and every sibling
   `version` in `[workspace.dependencies]` to the new version, give
   `CHANGELOG.md` a `## <version> — <date>` section, and update the README
   (see "The README" below). `Cargo.lock` follows (`cargo metadata`).
   For reproducible release builds that always compile the vendored AWS-LC
   instead of auto-linking a host system copy, set `AWS_LC_SYS_USE_SYSTEM=0`
   (see `README.md` "Build requirements").
2. **Gate.** `./scripts/gate.sh` passes with every step on the version
   commit.
3. **Nightly on the exact commit.** `./scripts/nightly.sh` (fuzz, soak,
   Miri, loom, minimal-versions, and the long simulator runs) passes on the
   version commit, and the run's id (CI run URL or the host and start time
   of a local run) is written in the release's checklist entry in its pull
   request (issue #316). A feature is never released in a nightly-free
   window after it first compiled. Run `scripts/record-soak.sh` on the
   release commit (or commit its `scripts/soak-result.txt` before any
   further engine/storage/runtime/sim source change) so the 20,000-seed
   release soak is recorded in the repository (issue #386).
4. **Conformance on the release's own history.** Run
   `CONFORMANCE_REQUIRE=all scripts/conformance/run.sh` on the version
   commit and commit its `scripts/conformance/results/*.txt` with the
   release, so every results file names a commit that is an ancestor of the
   tag with no change to `protocols/*/src`, `crates/server/src` or
   `crates/transport/src` after it (issue #242). A missing conformance tool
   fails the run under `CONFORMANCE_REQUIRE=all`.
5. **Offline release check.** `scripts/release-check.sh <version>` passes:
   workspace and sibling versions, the CHANGELOG section, the README
   release line and dependency snippets, `LICENSE-MIT` in every published
   crate directory, the recorded 20,000-seed soak result, and the
   conformance ancestry above.
6. **Advisories at the tag.** `cargo deny check` (and
   `cargo deny --manifest-path fuzz/Cargo.toml check`) passes online, with
   a freshly downloaded advisory database, on the version commit, confirming
   zero advisories, zero yanked crates in either lockfile, and no `ring`
   dependency on native targets (issues #385, #388).
7. **Signed tag.** `git tag -s v<version> -m "zero-rs <version>"` on the
   version commit, then `git tag -v v<version>` verifies and
   `scripts/release-check.sh <version> v<version>` passes, which also checks
   the signature.
8. **Publish in dependency order.** `cargo publish --workspace` publishes
   every crate in dependency order and resumes past crates already
   published. Publishing one at a time, the order is: `zero-rs-base`,
   `zero-rs-core`, `zero-rs-gateway`, `zero-rs-io`, `zero-rs-archive`,
   `zero-rs-auth`, `zero-rs-blob`, `zero-rs-http`, `zero-rs-mqtt`,
   `zero-rs-sinks`, `zero-rs-smtp`, `zero-rs-state`, `zero-rs-tenancy`,
   `zero-rs-testkit`, `zero-rs-wal`, `zero-rs-wire`, `zero-rs-cluster`,
   `zero-rs-hcodec`, `zero-rs-jmap`, `zero-rs-seal`, `zero-rs-transport`,
   `zero-rs-web`, `zero-rs-engine`, `zero-rs-h1`, `zero-rs-h2`, `zero-rs-h3`,
   `zero-rs-store`, `zero-rs-runtime`, `zero-rs-client`, `zero-rs-server`,
   `zero-rs-sim`, `zero-rs`. A crate that fails is fixed by a new patch
   version, never by re-publishing; resume with the crates after the last
   one published.
9. **Every crate exists.** Confirm each of the 32 crates is on crates.io at
   the version (`cargo search <name>` or the crates.io API), push the tag,
   and fast-forward the release branch to it.

Sibling requirements are exact in effect: each crate names its siblings at
the workspace version, the public API check (`scripts/api-check.py`) covers
every published crate, and crates are only ever published together.

## The versions of the peer protocol

The peer protocol, the messages replicas send each other, is versioned on
its own (WIRE.md, section 11). Before a release is tagged:

1. `Versions::RELEASED` in `crates/cluster/src/message.rs` names the
   versions the release speaks unless told otherwise. It is the newest
   version alone (`NEWEST`) while no released node speaks an older one in
   a hello: 0.3.0 was the first release to say its versions, at version 2
   (WIRE.md, section 11.4, rule 7). A release that adds a version keeps the
   one before it in `RELEASED` (rule 3), so a group is upgraded one node at
   a time.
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
