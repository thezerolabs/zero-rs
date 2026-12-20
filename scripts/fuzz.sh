#!/bin/sh
# Builds and runs the fuzz targets in fuzz/ with cargo-fuzz and libFuzzer (D459, D461).
#
#   scripts/fuzz.sh run [<target>[,<target>...]|all] [<seconds>] [<inputs>]
#       Runs the targets named, or all of them, one after another. Each runs FUZZ_JOBS libFuzzer
#       processes at once (default 6, the most allowed) for <seconds> (default 60), and stops
#       sooner if together they have run <inputs> inputs, when that is given and not 0.
#       FUZZ_ARGS adds libFuzzer flags, such as -len_control=0 to try long inputs at once.
#   scripts/fuzz.sh replay <target> <file>...
#       Runs a target once on each file given, to see a finding again.
#   scripts/fuzz.sh stats [<target>[,<target>...]|all]
#       Runs each target once over its corpus with ZR_FUZZ_STATS set, and prints the most work
#       it measured for inputs of each size, the time among it (the least of three runs of each
#       input): what its bounds on work and its time limit are set from (D462). For a
#       differential target, also how many inputs stop at each disagreement named open.
#   scripts/fuzz.sh seeds [<dir>]
#       Writes every target's seed corpus into <dir> (default fuzz/corpus).
#   scripts/fuzz.sh check
#       Lints the fuzz workspace, runs its tests, and runs every seed once with debug assertions,
#       and fails unless the binaries in fuzz/fuzz_targets, less those set apart below, the
#       targets "run all" runs and the targets that have seeds are the same, and each binary set
#       apart is still a binary. These, and the seeds, need only the stable
#       toolchain; the fuzzing itself needs nightly.
#
# The corpus a run grows, what it finds and its logs go to target/fuzz/ (FUZZ_WORK), which the
# build server keeps between jobs. The seeds in fuzz/corpus/<target> are read and never written.
# The limits each target runs under are set in `limits` below.
#
# A run ends with one line per target: the inputs run, the time and the limits. Every input that
# crashed, timed out, ran out of memory or leaked is then printed in base64, so that it can be
# taken from the log, and the exit status is 1. A target that runs 0 inputs, or fewer than
# <inputs> when <inputs> is given and greater than 0, also sets the exit status to 1.
#
# Needs the pinned nightly and cargo-fuzz:
#   rustup toolchain install nightly-2026-11-29
#   cargo install cargo-fuzz
set -eu
nightly="${FUZZ_TOOLCHAIN:-nightly-2026-11-29}"
jobs="${FUZZ_JOBS:-6}"
if [ "$jobs" -lt 1 ] || [ "$jobs" -gt 6 ]; then
  echo "fuzz: FUZZ_JOBS must be from 1 to 6" >&2
  exit 2
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${FUZZ_WORK:-$root/target/fuzz}"
all="fuzz_wire_frame fuzz_gateway_codec fuzz_record_wal fuzz_h1 fuzz_h2 fuzz_hcodec fuzz_h3
  fuzz_ws fuzz_mqtt fuzz_smtp fuzz_jmap fuzz_snapshot_blob fuzz_replica_segment fuzz_h1_diff
  fuzz_hcodec_diff fuzz_cluster_message fuzz_quic_group fuzz_auth_token fuzz_seal_envelope
  fuzz_rdma_ring fuzz_view_run fuzz_view_manifest
  fuzz_state_block fuzz_state_damage fuzz_state_device fuzz_state_filter fuzz_state_footer
  fuzz_state_id fuzz_state_index fuzz_state_intent fuzz_state_progress fuzz_state_ranges fuzz_state_seal
  fuzz_state_trailer fuzz_blob_message fuzz_hcodec_huffman fuzz_shm_ring
  fuzz_archive_segment fuzz_archive_manifest fuzz_control_frame"
# Any binaries that hold their target in themselves rather than in the library (D459).
apart=""

# limits <target>: the longest input in bytes, the seconds after which libFuzzer takes an input
# for a hang (each target's own time limit, which grows with the input, is far less: D462), the
# memory in MiB the process may hold, and the largest allocation in MiB that one input may ask for.
limits() {
  case "$1" in
    fuzz_gateway_codec | fuzz_hcodec) echo 4096 30 2048 256 ;;
    fuzz_record_wal | fuzz_snapshot_blob) echo 8192 60 2048 512 ;;
    fuzz_wire_frame | fuzz_ws | fuzz_jmap) echo 16384 60 2048 512 ;;
    fuzz_replica_segment) echo 32768 60 2048 512 ;;
    fuzz_h2) echo 32768 300 2048 512 ;;
    fuzz_h1_diff) echo 16384 60 2048 512 ;;
    fuzz_hcodec_diff | fuzz_hcodec_huffman) echo 4096 30 2048 256 ;;
    fuzz_cluster_message | fuzz_blob_message | fuzz_seal_envelope | fuzz_rdma_ring | fuzz_control_frame | fuzz_shm_ring | fuzz_archive_segment | fuzz_archive_manifest) echo 65536 30 2048 256 ;;
    fuzz_view_run | fuzz_view_manifest) echo 65536 60 2048 512 ;;
    fuzz_state_block) echo 16384 30 2048 256 ;;
    fuzz_state_footer | fuzz_state_intent | fuzz_state_seal | fuzz_state_trailer) echo 65536 30 2048 256 ;;
    fuzz_state_damage | fuzz_state_device | fuzz_state_filter | fuzz_state_id | fuzz_state_index | fuzz_state_progress | fuzz_state_ranges) echo 4096 30 2048 128 ;;
    fuzz_quic_group | fuzz_auth_token) echo 2048 30 2048 128 ;;
    *) echo 32768 60 2048 512 ;;
  esac
}

# build [<target>]: builds the target, or all of them, with debug assertions and overflow checks.
build() {
  if [ -n "${FUZZ_BIN_OVERRIDE:-}" ]; then
    bin="$FUZZ_BIN_OVERRIDE"
    return
  fi
  (cd "$root" && cargo "+$nightly" fuzz build --debug-assertions --target-dir "$work/build" "$@")
  bin="$work/build/$(rustc "+$nightly" -vV | sed -n 's/^host: //p')/release"
}

# fuzz <target> <seconds> <inputs>: one run of one target, and its report.
fuzz() {
  t="$1"
  seconds="$2"
  inputs="$3"
  set -- $(limits "$t")
  max_len="$1"
  timeout="$2"
  rss="$3"
  malloc="$4"
  corpus="$work/corpus/$t"
  found="$work/found/$t"
  logs="$work/logs/$t"
  seeds="$root/fuzz/corpus/$t"
  [ -d "$seeds" ] || seeds=""
  mkdir -p "$corpus" "$found"
  rm -rf "$logs"
  mkdir -p "$logs"
  runs=-1
  if [ "$inputs" -gt 0 ]; then
    runs=$(((inputs + jobs - 1) / jobs))
  fi
  mark="$logs/start"
  : > "$mark"
  start="$(date +%s)"
  (cd "$logs" && "$bin/$t" -jobs="$jobs" -workers="$jobs" -max_total_time="$seconds" \
    -runs="$runs" -max_len="$max_len" -timeout="$timeout" -rss_limit_mb="$rss" \
    -malloc_limit_mb="$malloc" -artifact_prefix="$found/" -print_final_stats=1 \
    ${FUZZ_ARGS:-} "$corpus" $seeds > main.log 2>&1) || true
  elapsed=$(($(date +%s) - start))
  ran="$(cat "$logs"/fuzz-*.log 2>/dev/null |
    sed -n 's/^stat::number_of_executed_units: *//p' | awk '{s += $1} END {print s + 0}')"
  cov="$(cat "$logs"/fuzz-*.log 2>/dev/null | grep -o 'cov: [0-9]*' |
    awk '$2 > m {m = $2} END {print m + 0}')"
  new="$(find "$found" -type f -newer "$mark" \( -name 'crash-*' -o -name 'timeout-*' \
    -o -name 'oom-*' -o -name 'leak-*' \) | sort)"
  slow="$(find "$found" -type f -newer "$mark" -name 'slow-unit-*' | wc -l | tr -d ' ')"
  count="$(printf '%s' "$new" | grep -c . || true)"
  echo "fuzz: $t: $ran inputs in ${elapsed}s, $jobs jobs, -max_len=$max_len" \
    "-timeout=$timeout -rss_limit_mb=$rss -malloc_limit_mb=$malloc; cov $cov," \
    "corpus $(ls "$corpus" | wc -l | tr -d ' '), $count found, $slow slow"
  if [ "$count" -gt 0 ]; then
    shown=0
    for f in $new; do
      echo "fuzz: $t: found $(basename "$f"), $(wc -c < "$f" | tr -d ' ') bytes"
      # The first few are run again on their own, for a backtrace.
      if [ "$shown" -lt 3 ]; then
        shown=$((shown + 1))
        RUST_BACKTRACE=1 "$bin/$t" -timeout="$timeout" -rss_limit_mb="$rss" \
          -malloc_limit_mb="$malloc" "$f" 2>&1 | awk '/rust_fuzzer_test_input/ {exit}
            !/^INFO:|^ +#[0-9]+ 0x|^NOTE: libFuzzer|^ +Combine libFuzzer/' | head -60 || true
      fi
      echo "-----BEGIN $(basename "$f")-----"
      base64 "$f"
      echo "-----END $(basename "$f")-----"
    done
    status=1
  fi
  if [ "$ran" -le 0 ]; then
    echo "fuzz: $t: ran 0 inputs" >&2
    status=1
  elif [ "$inputs" -gt 0 ] && [ "$ran" -lt "$inputs" ]; then
    echo "fuzz: $t: ran $ran inputs, fewer than requested $inputs" >&2
    status=1
  fi
}

# stats <target>: the most work the target measured over its corpus, for each size of input.
stats() {
  t="$1"
  set -- $(limits "$t")
  corpus="$work/corpus/$t"
  seeds="$root/fuzz/corpus/$t"
  [ -d "$seeds" ] || seeds=""
  out="$work/logs/$t.stats"
  mkdir -p "$corpus" "$work/logs"
  ZR_FUZZ_STATS=1 "$bin/$t" -runs=0 -max_len="$1" -timeout="$2" -rss_limit_mb="$3" \
    -malloc_limit_mb="$4" "$corpus" $seeds > "$out" 2>&1 ||
    echo "fuzz: $t: an input failed, so the inputs after it were not measured: see $out"
  # A differential target prints each open finding an input stops at, once for each of the
  # three runs of the input.
  sed -n 's/^zr-fuzz-open //p' "$out" | sort | uniq -c |
    awk '{ n = $1; $1 = ""; printf "fuzz:%s: %d inputs stop here\n", $0, n / 3 }'
  sed -n 's/^zr-fuzz-stats //p' "$out" | awk -v t="$t" '
    {
      i = index($0, ": "); what = substr($0, 1, i - 1); split(substr($0, i + 2), f, " ")
      used = f[1] + 0; units = f[3] + 0; size = 1; while (size < units) size *= 2
      key = what "\t" size
      if (!(key in most) || used > most[key]) { most[key] = used; at[key] = units }
    }
    END { for (key in most) print t "\t" key "\t" most[key] "\t" at[key] }' |
    sort -t "$(printf '\t')" -k2,2 -k3,3n | awk -F '\t' '{
      printf "fuzz: %s: %s: inputs up to %d bytes: at most %d, at %d bytes\n", $1, $2, $3, $4, $5 }'
}

# targets <which>: the targets named, or all of them.
targets() {
  if [ "$1" = all ]; then echo $all; else echo "$1" | tr ',' ' '; fi
}

what="${1:-run}"
[ "$#" -gt 0 ] && shift
case "$what" in
  run)
    which="${1:-all}"
    seconds="${2:-60}"
    inputs="${3:-0}"
    build
    status=0
    for t in $(targets "$which"); do
      fuzz "$t" "$seconds" "$inputs"
    done
    exit "$status"
    ;;
  stats)
    build
    for t in $(targets "${1:-all}"); do
      stats "$t"
    done
    ;;
  replay)
    t="$1"
    shift
    build "$t"
    "$bin/$t" "$@"
    ;;
  seeds)
    dir="${1:-$root/fuzz/corpus}"
    (cd "$root" && cargo run --target-dir "$work/seeds" \
      --manifest-path fuzz/Cargo.toml --example seeds -- "$dir")
    ;;
  check)
    (cd "$root" && cargo clippy --target-dir "$work/seeds" \
      --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings)
    (cd "$root" && cargo test --target-dir "$work/seeds" \
      --manifest-path fuzz/Cargo.toml --lib)
    rm -rf "$work/seeds-check"
    "$0" seeds "$work/seeds-check"
    # Every binary not set apart is run by "run all" and has seeds, and nothing else is.
    for t in $apart; do
      if [ ! -e "$root/fuzz/fuzz_targets/$t.rs" ]; then
        echo "fuzz: $t is set apart and is not a binary" >&2
        exit 1
      fi
    done
    if [ -n "$apart" ]; then
      binaries="$(ls "$root/fuzz/fuzz_targets" | sed -n 's/\.rs$//p' |
        grep -vxF -e "$(printf '%s\n' $apart)" | sort)"
    else
      binaries="$(ls "$root/fuzz/fuzz_targets" | sed -n 's/\.rs$//p' | sort)"
    fi
    listed="$(printf '%s\n' $all | sort)"
    seeded="$(ls "$work/seeds-check" | sort)"
    if [ "$binaries" != "$listed" ] || [ "$binaries" != "$seeded" ]; then
      echo "fuzz: the targets differ: binaries:" $binaries "; run all:" $listed \
        "; with seeds:" $seeded >&2
      exit 1
    fi
    # Verify that `run` fails when any target executes 0 inputs or fewer than `<inputs>`.
    st="$work/floor-self-test"
    rm -rf "$st"
    mkdir -p "$st/bin"
    for t in $all; do
      cat > "$st/bin/$t" <<'STUB'
#!/bin/sh
echo "stat::number_of_executed_units: ${FAKE_RAN:-0}" > fuzz-0.log
STUB
      chmod +x "$st/bin/$t"
    done
    if FAKE_RAN=0 FUZZ_WORK="$st/w0" FUZZ_JOBS=1 FUZZ_BIN_OVERRIDE="$st/bin" \
      "$0" run fuzz_wire_frame 1 0 > /dev/null 2>&1; then
      echo "fuzz: self-test failed: 0 executed units exited 0" >&2
      exit 1
    fi
    if FAKE_RAN=999999 FUZZ_WORK="$st/w1" FUZZ_JOBS=1 FUZZ_BIN_OVERRIDE="$st/bin" \
      "$0" run all 1 1000000 > /dev/null 2>&1; then
      echo "fuzz: self-test failed: fewer than 1000000 inputs exited 0" >&2
      exit 1
    fi
    if ! FAKE_RAN=1000000 FUZZ_WORK="$st/w2" FUZZ_JOBS=1 FUZZ_BIN_OVERRIDE="$st/bin" \
      "$0" run all 1 1000000 > /dev/null 2>&1; then
      echo "fuzz: self-test failed: 1000000 inputs exited non-zero" >&2
      exit 1
    fi
    rm -rf "$st"
    ;;
  *)
    echo "usage: scripts/fuzz.sh run [<target>[,<target>...]|all] [<seconds>] [<inputs>]" >&2
    echo "       scripts/fuzz.sh replay <target> <file>..." >&2
    echo "       scripts/fuzz.sh stats [<target>[,<target>...]|all]" >&2
    echo "       scripts/fuzz.sh seeds [<dir>]" >&2
    echo "       scripts/fuzz.sh check" >&2
    exit 2
    ;;
esac
