#!/bin/sh
# Runs the gate or the nightly checks on a build server, for the commits that reach a clone of
# the repository kept there for this. cron starts it (see `crontab` beside this file), so nobody
# has to.
#
#   run.sh gate      for each watched branch whose tip has not been through the gate yet:
#                    checks the tip out and runs scripts/gate.sh
#   run.sh nightly   checks out the tip of the first watched branch and runs scripts/nightly.sh
#
#   ZR_CI_REPO      the clone to work in (required). Its remote `origin` is fetched before each
#                   run. Nothing else may use it: commits are checked out in it, over whatever is
#                   there.
#   ZR_CI_BRANCHES  the branches to watch, separated by spaces (default: main)
#   ZR_CI_STATE     where results are kept (default: beside the clone, its name with .ci added)
#   ZR_CI_NOTIFY    a command to run when a run fails, given the line of its result as one
#                   argument: whatever sends that line to the people who should see it. Optional.
#
# Every run adds one line to $ZR_CI_STATE/results: the time, gate or nightly, the branch, the
# commit, passed or FAILED, and the file under $ZR_CI_STATE/logs/ that holds its output. A run
# that fails also prints that line and the end of its output, and the script then exits 1, so
# that cron's own mail carries it where MAILTO is set.
#
# The gate is run on the tip of a branch as it is when cron comes round, as a hosted runner runs
# it on the tip of a push: of several commits that arrive together, the last one is checked.
#
# One run goes on at a time. A gate that finds another run under way leaves at once, and the
# next one takes up what it would have checked. The nightly checks wait for their turn.
set -eu

# check <gate|nightly> <branch> <commit>: one run, and its line in the results.
check() {
  name="$(printf '%s' "$2" | tr -c 'A-Za-z0-9._-' '_')"
  log="$state/logs/$(date -u +%Y%m%d-%H%M%S)-$1-$name-$(printf '%.12s' "$3").log"
  git -C "$repo" checkout --quiet --detach --force "$3"
  if (cd "$repo" && "scripts/$1.sh") > "$log" 2>&1; then
    result=passed
  else
    result=FAILED
  fi
  [ "$1" = gate ] && printf '%s\n' "$3" > "$state/seen/$name"
  line="$(date -u +%Y-%m-%dT%H:%M:%SZ) $1 $2 $3 $result $log"
  printf '%s\n' "$line" >> "$state/results"
  [ "$result" = passed ] && return 0
  echo "ci: $line"
  tail -n 40 "$log"
  if [ -n "${ZR_CI_NOTIFY:-}" ]; then
    $ZR_CI_NOTIFY "$line" || echo "ci: the command of ZR_CI_NOTIFY failed" >&2
  fi
  return 1
}

# locked: takes the lock, or says that a run that is still alive holds it.
locked() {
  if mkdir "$state/lock" 2> /dev/null; then
    echo "$$" > "$state/lock/pid"
    return 0
  fi
  holder="$(cat "$state/lock/pid" 2> /dev/null || true)"
  if [ -n "$holder" ] && kill -0 "$holder" 2> /dev/null; then
    return 1
  fi
  # Left by a run that did not end in order, as after a restart of the machine.
  echo "$$" > "$state/lock/pid"
}

# The whole run is one function, read to its end before any of it runs: the script itself may be
# among the files a checkout replaces.
main() {
  what="${1:-}"
  case "$what" in
    gate | nightly) ;;
    *)
      echo "usage: run.sh gate|nightly" >&2
      exit 2
      ;;
  esac
  repo="${ZR_CI_REPO:?set ZR_CI_REPO to the clone to work in}"
  repo="$(cd "$repo" && pwd)"
  branches="${ZR_CI_BRANCHES:-main}"
  state="${ZR_CI_STATE:-$repo.ci}"
  mkdir -p "$state/logs" "$state/seen"
  until locked; do
    [ "$what" = nightly ] || exit 0
    sleep 60
  done
  trap 'rm -rf "$state/lock"' EXIT
  git -C "$repo" fetch --quiet --prune origin
  status=0
  for branch in $branches; do
    if ! commit="$(git -C "$repo" rev-parse --verify --quiet "refs/remotes/origin/$branch^{commit}")"; then
      echo "ci: origin has no branch $branch" >&2
      status=1
      continue
    fi
    if [ "$what" = gate ]; then
      name="$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')"
      [ "$(cat "$state/seen/$name" 2> /dev/null || true)" = "$commit" ] && continue
    fi
    check "$what" "$branch" "$commit" || status=1
    [ "$what" = nightly ] && break
  done
  exit "$status"
}

main "$@"
