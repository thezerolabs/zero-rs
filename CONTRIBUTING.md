# Contributing to zero-rs

zero-rs is a Rust workspace: edition 2024, resolver 3, and the Rust version named by
`rust-version` in `Cargo.toml` (1.100 at present). Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
for how it is built, [docs/GUARANTEES.md](docs/GUARANTEES.md) for what it promises, and
[docs/DECISIONS.md](docs/DECISIONS.md) for every decision and its reason, before you change
something they describe. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## The gate

`scripts/gate.sh` is what every change has to pass. Run it before you send a change:

```sh
scripts/gate.sh                  # every step
scripts/gate.sh clippy test      # the steps named
GATE_STEPS="lock fmt clippy test doc fuzz" scripts/gate.sh   # the steps in this variable
```

It runs each step whatever the ones before it did, prints one line for each, exits 1 if any
failed, and keeps each step's output in `target/gate/<step>.log` (`GATE_LOGS` moves them). The
steps:

| Step | What it checks |
| :--- | :--- |
| `lock` | `Cargo.lock` and `fuzz/Cargo.lock` are what the manifests ask for (`cargo metadata --locked`) |
| `fmt` | the workspace and the fuzz workspace are formatted, with rustfmt's defaults (D139) |
| `readme` | `scripts/readme-check.py`: `README.md` names the workspace's release, and its links work |
| `api` | `scripts/api-check.py`: `docs/API.md` covers every published public item and `CHANGELOG.md` lists every break |
| `clippy` | no lint, in any target, with every feature (`-D warnings`; D131, D139), plus default features of `zero-rs-store`, `zero-rs-client`, `zero-rs-runtime` and `zero-rs-server` |
| `test` | `cargo test --workspace --all-features --no-fail-fast` (or `cargo nextest run` when installed, plus doc-tests), then default features of `zero-rs-store`, `zero-rs-client`, `zero-rs-runtime` and `zero-rs-server` |
| `doc` | the documentation builds with no warning |
| `fuzz` | `scripts/fuzz.sh check`: the fuzz workspace's lints and tests, and every seed run once |
| `msrv` | the same tests under the toolchain that is the `rust-version` of `Cargo.toml` |
| `deny` | `cargo deny check` with `deny.toml`, for the workspace and the fuzz workspace: advisories, yanked versions, licences, banned crates and sources |
| `loom` | the loom models of `zero-rs-base`, `zero-rs-state` and `zero-rs-runtime` compile under `--cfg loom` |
| `interop` | `scripts/interop.sh`: third-party clients against one live `zr-ledger` across all 10 protocols |

What it needs:

- The stable toolchain with rustfmt and clippy. The gate is known to pass with 1.100; a newer
  toolchain can bring lints of its own.
- For `msrv`, an installed toolchain whose version is the `rust-version`. It looks through
  `rustup toolchain list` and asks each toolchain for its `rustc --version`. `1.100` matches any
  installed 1.100.x; a version with three parts matches only itself. It installs nothing, and when
  none matches it fails with a line that names the version and the toolchains it found. When the
  toolchain that cargo uses without an override is that version and the `test` step has passed
  earlier in the same run, it says so and does not run the tests again; named alone, or after a
  `test` that failed or was left out, it runs them. If you have no such toolchain, leave the step out with `GATE_STEPS`, as above.
- For `deny`, cargo-deny (`cargo install --locked cargo-deny`) and the network: it downloads the
  advisory database each time it runs. It installs nothing, and fails, saying so, without it.
- On Linux, where io_uring must be there, set `ZR_EXPECT_URING=1`, so that a run in which the log
  fell back to plain writes fails instead of passing on the slower path.
- Native build requirements for `aws-lc-sys`: a C compiler is always required; `CMake` and
  `libclang` are required for FIPS, no-asm, sanitizer, or non-pregenerated targets. Set
  `AWS_LC_SYS_USE_SYSTEM=0` to force building the vendored AWS-LC rather than auto-linking a host
  system copy.

Work on one crate with `cargo test -p zero-rs-<name> --all-features` and run the gate before you
send the change. A test that fails now and then is a defect to find, not a test to run again.

Longer checks are in `scripts/nightly.sh`, which runs Miri, the models of the two queues under
loom, every fuzz target for a fixed time, the soak of one node and the chaos runs of a replicated
group. They need the pinned nightly toolchain with Miri and rust-src and `cargo-fuzz`; the heads
of `scripts/miri.sh` and `scripts/fuzz.sh` give the commands. `scripts/ci/README.md` says how the
two scripts are run without anyone running them.

## The rules

These are the rules of the repository. Code and tests are held to them, and each rests on a
decision you can read.

1. **The state machines do no I/O.** `zero-rs-core`, `zero-rs-engine`, `zero-rs-cluster`,
   `zero-rs-gateway`, `zero-rs-wire` and every crate under `protocols/` never make a socket or
   disk system call, read a clock, spawn a thread or draw entropy from the system. Time, bytes,
   datagrams and seeded randomness are passed in by the driver (`zero-rs-runtime`,
   `zero-rs-server`, or `zero-rs-sim`), so that the simulator runs the code that production
   runs. Two narrow non-state-machine RNG exceptions are permitted and enforced by
   `scripts/layer-check.py`: `zero-rs-wire::crypto` standalone signature helpers using AWS-LC's
   internal RNG (`SystemRandom`) per D877, and `zero-rs-engine`'s once-per-process `table_seed()`
   SipHash DoS seed (`OsEntropy`) per D611. Engine fixed rule 8 (the "Fixed rules" of
   `docs/DECISIONS.md`).
2. **`unsafe` is in two crates.** Only `zero-rs-base` and `zero-rs-io` may contain `unsafe`. Every
   other crate has `#![forbid(unsafe_code)]` at its root. Every `unsafe` block has a
   `// SAFETY:` comment that says why it is sound, and new or changed `unsafe` has to pass Miri:
   `scripts/miri.sh`, which uses the pinned nightly and `MIRIFLAGS` with strict provenance. Where
   Miri cannot run the code (io_uring, for one), the native tests on Linux stand in, and the head
   of `scripts/miri.sh` says which. D10, D204; D412 and D484 for Miri.
3. **Dependencies point down.** A crate depends only on crates of a lower layer, and cargo
   refuses a cycle. As the manifests stand, the topological layers (0 through 8, including optional
   dependencies and checked by `scripts/layer-check.py`) are:
   - Layer 0: `base`, `core`;
   - Layer 1: `gateway`, `io`;
   - Layer 2: `archive`, `auth`, `blob`, `http`, `mqtt`, `sinks`, `smtp`, `state`, `tenancy`, `testkit`, `wal`, `wire`;
   - Layer 3: `cluster`, `hcodec`, `jmap`, `seal`, `transport`, `web`;
   - Layer 4: `engine`, `h1`, `h2`, `h3`, `store`;
   - Layer 5: `runtime`;
   - Layer 6: `client`, `server`;
   - Layer 7: `bench`, `sim`;
   - Layer 8: `zero-rs`.

   `zero-rs-client` defaults to `["tls"]` at layer 3 without `runtime` or `archive` and reaches
   layer 6 only when its optional `dir` or `archive` CLI features are enabled. A new dependency
   that points up, or that makes a cycle, is wrong. A dev-dependency can reach elsewhere, but only
   for tests. No crate takes an async runtime (such as tokio or async-std) as a dependency, and an
   embedding program is never made to have one. Prefer no new external dependency; if you add one,
   say why in the change. D8; D6 and D80 for the runtime.
4. **Durability and overload are honest.** Under `Durability::Strict`, a command is never
   acknowledged before its record is durable: the sync of the local log in a single node, the
   commit by a quorum in a replicated group. A failed write or sync stops the partition and is
   never retried. Every queue, buffer and table has a bound; when one is full, the request is
   refused at once with `Overloaded` (or the protocol's equivalent), and what a connection holds
   between calls is charged to the server's memory budget, `zr_gateway::Budget`. Engine fixed
   rules 1, 2 and 7; D213, and D242 for the carriers that D213 left out.
5. **A claim of speed is measured against the build before it.** A change made for speed, and a
   figure written into a document, comes from `zr-bench` on release builds, run natively on a
   machine that is quiet, with the two builds alternating over at least 8 rounds. The record
   names the build, the machine, the load on it and the command (D142). A change that does not
   beat the build before it by more than the difference between runs is discarded, and the
   reason is recorded; D243 is an example, where a latch stayed because removing it did not help.
6. **Lints and formatting have no exceptions without a reason.** Clippy is clean on every crate,
   target and feature. A lint is allowed only at the place, with its reason in a comment next to
   it (D131, D139), and never to hide a warning. The format is rustfmt's defaults, with no
   configuration file.
7. **Every decision is appended to the log.** Any choice that a later reader would ask about,
   such as a default, a limit, a format, a design you picked from alternatives, or a thing you
   tried that did not work, is a new row at the bottom of the last table of `docs/DECISIONS.md`:
   `| D<next number> | what was decided | why, with the evidence |`. Numbers go on from the last
   row. Never rewrite or remove an earlier row: a later row that changes an earlier decision says
   which one and how. Delegated decisions are rows of the same kind; the owner's decisions are
   the `O` rows, which only the owner changes.

## Changes

- Follow the style around you. Comments and documentation are plain English that say what a thing
  is for and why. Test names are sentences, such as `a_key_whose_new_reply_cannot_fit_is_forgotten`.
- A bug is shown by a test that fails before the change and passes after it. Keep the test.
- Never remove an assertion from a test, ignore a test, or weaken one to get green; find the cause.
- A change to what zero-rs promises goes into `docs/GUARANTEES.md` with the change that makes it
  true; a change to how it is built goes into `docs/ARCHITECTURE.md`.
- A commit message is one plain sentence that says what the commit does.
- No local path, user name, address or secret goes into the repository.

The licence of the repository is in `LICENSE-MIT`.
