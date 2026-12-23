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
#   ZR_CI_BRANCHES  the branches to watch, separated by spaces (default: develop)
#   ZR_CI_TAGS      optional glob of tags to gate when new (default: v*)
#   ZR_CI_STATE     where results are kept (default: beside the clone, its name with .ci added)
#   ZR_CI_NOTIFY    a command to run when a run fails, given the line of its result as one
#                   argument: whatever sends that line to the people who should see it. Optional.
#   ZR_CI_GITHUB_REPO        optional owner/repo (e.g. thezerolabs/zero-rs) for publishing commit
#                            statuses from the build server when ZR_CI_GITHUB_TOKEN_FILE is set
#   ZR_CI_GITHUB_TOKEN_FILE  path to a file holding a GitHub token with statuses write permission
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

# publish_status <commit> <pending|success|failure> <context> <description>
publish_status() {
  [ -n "${ZR_CI_GITHUB_REPO:-}" ] && [ -n "${ZR_CI_GITHUB_TOKEN_FILE:-}" ] || return 0
  [ -r "$ZR_CI_GITHUB_TOKEN_FILE" ] || return 0
  _tok="$(tr -d '\r\n' < "$ZR_CI_GITHUB_TOKEN_FILE")"
  [ -n "$_tok" ] || return 0
  curl -fsS -X POST \
    -H "Accept: application/vnd.github+json" \
    -H "Authorization: Bearer $_tok" \
    -d "{\"state\":\"$2\",\"context\":\"$3\",\"description\":\"$4\"}" \
    "https://api.github.com/repos/$ZR_CI_GITHUB_REPO/statuses/$1" > /dev/null ||
    echo "ci: failed to publish status $2 for $1 ($3)" >&2
}

# check <gate|nightly> <ref-label> <commit> <seen-key>: one run, and its line in the results.
check() {
  name="$4"
  log="$state/logs/$(date -u +%Y%m%d-%H%M%S)-$1-$name-$(printf '%.12s' "$3").log"
  publish_status "$3" pending "build-server/$1" "Running scripts/$1.sh on $2"
  git -C "$repo" checkout --quiet --detach --force "$3"
  if (cd "$repo" && "scripts/$1.sh") > "$log" 2>&1; then
    result=passed
    publish_status "$3" success "build-server/$1" "scripts/$1.sh passed on $2"
  else
    result=FAILED
    publish_status "$3" failure "build-server/$1" "scripts/$1.sh failed on $2"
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
  branches="${ZR_CI_BRANCHES:-develop}"
  tags_glob="${ZR_CI_TAGS:-v*}"
  state="${ZR_CI_STATE:-$repo.ci}"
  mkdir -p "$state/logs" "$state/seen"
  until locked; do
    [ "$what" = nightly ] || exit 0
    sleep 60
  done
  trap 'rm -rf "$state/lock"' EXIT
  git -C "$repo" fetch --quiet --prune --tags origin
  status=0
  for branch in $branches; do
    if ! commit="$(git -C "$repo" rev-parse --verify --quiet "refs/remotes/origin/$branch^{commit}")"; then
      echo "ci: origin has no branch $branch" >&2
      status=1
      continue
    fi
    name="$(printf '%s' "$branch" | tr -c 'A-Za-z0-9._-' '_')"
    if [ "$what" = gate ]; then
      [ "$(cat "$state/seen/$name" 2> /dev/null || true)" = "$commit" ] && continue
    fi
    check "$what" "$branch" "$commit" "$name" || status=1
    [ "$what" = nightly ] && break
  done
  if [ "$what" = gate ] && [ -n "$tags_glob" ]; then
    for tag in $(git -C "$repo" for-each-ref --format='%(refname:short)' "refs/tags/$tags_glob"); do
      commit="$(git -C "$repo" rev-parse --verify --quiet "refs/tags/$tag^{commit}")" || continue
      name="tag_$(printf '%s' "$tag" | tr -c 'A-Za-z0-9._-' '_')"
      [ "$(cat "$state/seen/$name" 2> /dev/null || true)" = "$commit" ] && continue
      check gate "$tag" "$commit" "$name" || status=1
    done
  fi
  exit "$status"
}

main "$@"
