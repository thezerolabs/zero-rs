# Running the checks without anyone running them

Two scripts hold everything that is checked:

- `scripts/gate.sh`: what every commit has to pass. The lock files, the format, the lints, the
  tests, the documentation build, the check of the fuzz workspace, the audit of the
  dependencies with cargo-deny, the compilation of the loom models, and the end-to-end
  `interop` step (`scripts/interop.sh`) across all 10 protocol surfaces.
- `scripts/nightly.sh`: the long checks. Miri, the models of the two queues under loom, every
  fuzz target for a fixed time on the corpus kept from earlier runs, the soak of one node, and
  the chaos runs of a replicated group.

Each prints one line for every step and exits 1 if any step failed. The head of each script
lists its steps and the variables that size them.

The gate also prints the totals of its tests (`gate: tests: binaries N passed M failed F ignored I`) and each step's exit. The test
step stops after `GATE_TEST_LIMIT` seconds (2700 by default) and says so. A caller that must have
io_uring sets `ZR_EXPECT_URING=1` in the environment of the call, as the build server's crontab
does; the gate passes it through and never sets it. A machine that runs the gate needs about
1 GiB of free memory beyond what the build uses: the engine's `record_limit` test takes about
512 MiB and the core's test of a fact that is too long about 256 MiB.

This directory holds definitions for both runners. Each only calls those two scripts.
**The build server runs the full `io_uring` gate and nightly.** `.github/workflows/gate.yml`
(copied from `hosted/gate.yml`) runs the fast, bounded-disk gate steps (`lock`, `fmt`, `readme`,
`api`, `clippy`, `doc`, `fuzz`, `deny`, and `loom`) on every push to `develop`, every
`v*` tag, and every pull request so every commit and release tag carries a public status check.
`hosted/nightly.yml` stays inactive unless copied to `.github/workflows/`.

## The build server (`build-server/`)

`run.sh` keeps a clone of the repository up to date, runs the gate on every new tip of the
branches it watches and the long checks once a night, and writes a line for each run. `crontab`
starts it. Its head describes its variables and where the results go.

To turn it on, on the server, as the user that builds:

1. Install the toolchains the scripts need: the stable toolchain with rustfmt and clippy; the
   toolchain that is the `rust-version` of `Cargo.toml` (`1.100` means any release 1.100.x, and
   the stable toolchain is that one while the two are the same), which the `msrv` step of the gate
   looks for and never installs; and for the long checks the pinned nightly with Miri and
   rust-src and cargo-fuzz (the heads of `scripts/miri.sh` and `scripts/fuzz.sh` give the
   commands). The `deny` step of the gate needs cargo-deny (`cargo install --locked cargo-deny`),
   and the network, to fetch the advisory database. The `interop` step runs `scripts/interop.sh`
   and never skips: it needs OpenSSL, `curl` (with HTTP/2, MQTT, and at least one HTTP/3 client
   among HTTP/3-enabled `curl`, `quiche-client`, or `aioquic` in `$HOME/.local/conformance`),
   Python 3, and Node (with built-in `http2`, `WebSocket`, and `fetch`).
2. Clone the repository into a directory that nothing else uses, for example `/srv/ci/zero-rs`.
   The clone's `origin` must be reachable without a password.
3. Copy `build-server/crontab`, set `ZR_CI_REPO` and `ZR_CI_BRANCHES` (defaults to `develop`;
   `run.sh gate` also checks new `v*` tags) in the copy, and set `MAILTO`, `ZR_CI_NOTIFY`, or
   `ZR_CI_GITHUB_REPO` + `ZR_CI_GITHUB_TOKEN_FILE` to publish `build-server/gate` and
   `build-server/nightly` commit statuses back to GitHub. Without notification settings, a failure
   is only a line in the results file.
4. Install the copy with `crontab <the copy>`. This replaces the user's crontab: add the lines
   to it by hand with `crontab -e` if it has others.

To turn it off, remove the lines from the user's crontab.

## A hosted runner (`hosted/`)

`gate.yml` and `nightly.yml` are GitHub Actions workflows. `gate.yml` is active at
`.github/workflows/gate.yml` and runs the fast, bounded-disk gate steps on every push to
`develop`, every `v*` tag, and every pull request (leaving `test`, `msrv`, and `interop` — whose
debug test binaries exceed hosted-runner free disk and whose `zr-ledger` open-files demand exceeds
`ubuntu-latest`'s 65,536 hard limit — to the build server). `nightly.yml` runs the
long checks once a night and when asked to, and keeps the fuzz corpus from one night to the next
in the runner's cache; copy it to `.github/workflows/` to enable it.

A hosted runner gives no promise that the kernel allows io_uring. Where it does, add
`ZR_EXPECT_URING: "1"` to the `env` of `gate.yml`, so that a run in which the log fell back to
plain writes fails instead of passing on the slower path.

## Adding a check

A check that every commit must pass is a step of `scripts/gate.sh`. A long one is a line in the
list at the top of `scripts/nightly.sh`. Both scripts name, in a comment, the steps that wait
for what they would run. The runner definitions stay as they are.
