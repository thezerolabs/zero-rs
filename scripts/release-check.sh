#!/bin/sh
# The offline checks a release tag must pass (docs/RELEASING.md). Prints one line for each check
# and exits 1 if any failed.
#
#   scripts/release-check.sh <version> [<tag>]
#
# <version> is the workspace version being released (for example 0.4.1). With <tag>, the checks
# run against the tagged commit and the tag's signature is verified; without one, against HEAD.
#
# Checks:
#   version     [workspace.package] version and every sibling requirement in
#               [workspace.dependencies] name <version>
#   changelog   CHANGELOG.md has a "## <version>" section
#   readme      README.md names "Version <version> is the current release." and uses
#               "<major>.<minor>" in zero-rs dependency snippets (issue #383)
#   licenses    every published crate directory tracks LICENSE-MIT (issue #393)
#   soak        scripts/soak-result.txt records a passing >= 20,000-seed soak on an
#               ancestor commit with no engine/storage/runtime/sim source changes after it
#               (issue #386)
#   conformance every scripts/conformance/results/*.txt names a commit that is an ancestor of the
#               release commit, and no carrier, edge or TLS source (protocols/*/src,
#               crates/server/src, crates/transport/src) changed after it
#   tag         (with <tag>) `git tag -v <tag>` verifies, and the tag names the checked commit
#
# What needs the network (publishing, `cargo deny check` with a fresh advisory database, the
# crates.io existence check) and the nightly run are steps of docs/RELEASING.md, not of this
# script.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 1

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: scripts/release-check.sh <version> [<tag>]" >&2
  exit 2
fi
version="$1"
tag="${2:-}"
failed=""

fail() {
  echo "release-check: $1: FAILED: $2"
  failed="$failed $1"
}

ok() {
  echo "release-check: $1: ok"
}

if [ -n "$tag" ]; then
  ref="$(git rev-parse --verify --quiet "$tag^{commit}")" || {
    echo "release-check: no such tag: $tag" >&2
    exit 2
  }
else
  ref="$(git rev-parse HEAD)"
fi

# version: the workspace version and every sibling requirement.
ws_version="$(git show "$ref:Cargo.toml" | sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' | head -n 1)"
if [ "$ws_version" != "$version" ]; then
  fail version "[workspace.package] version is '$ws_version', not '$version'"
else
  stale="$(git show "$ref:Cargo.toml" | sed -n '/^\[workspace.dependencies\]/,/^\[/p' |
    grep 'path = ' | grep -v "version = \"=\{0,1\}$version\"" || true)"
  if [ -n "$stale" ]; then
    fail version "sibling requirements not at $version:
$stale"
  else
    ok version
  fi
fi

# changelog: a section for the version.
if git show "$ref:CHANGELOG.md" | grep -q "^## $version\( \|$\)"; then
  ok changelog
else
  fail changelog "CHANGELOG.md has no '## $version' section"
fi

# readme: README.md matches the workspace version and <major>.<minor> snippets.
minor="$(printf '%s' "$version" | awk -F. '{ print $1 "." $2 }')"
readme_text="$(git show "$ref:README.md")"
readme_bad=""
if ! printf '%s\n' "$readme_text" | grep -qF "Version $version is the current release."; then
  readme_bad="$readme_bad missing 'Version $version is the current release.'"
fi
bad_dep="$(printf '%s\n' "$readme_text" | grep -E 'zero-rs[[:space:]]*=[[:space:]]*\{[[:space:]]*version[[:space:]]*=' | grep -vF "version = \"$minor\"" || true)"
if [ -n "$bad_dep" ]; then
  readme_bad="$readme_bad mismatched zero-rs dependency snippet: $bad_dep"
fi
if [ -n "$readme_bad" ]; then
  fail readme "$readme_bad"
else
  ok readme
fi

# licenses: every published crate directory tracks LICENSE-MIT.
lic_missing=""
for m in $(git ls-tree --name-only "$ref" crates protocols ext | while read -r top; do
  git ls-tree --name-only "$ref" "$top/" | while read -r sub; do
    git cat-file -e "$ref:$sub/Cargo.toml" 2> /dev/null && printf '%s\n' "$sub"
  done
done); do
  if git show "$ref:$m/Cargo.toml" | grep -qE '^publish[[:space:]]*=[[:space:]]*false'; then
    continue
  fi
  if ! git cat-file -e "$ref:$m/LICENSE-MIT" 2> /dev/null; then
    lic_missing="$lic_missing $m"
  fi
done
if [ -n "$lic_missing" ]; then
  fail licenses "published crates missing LICENSE-MIT:$lic_missing"
else
  ok licenses
fi

# soak: a recorded >= 20,000-seed soak pass on the release's own history.
if ! git cat-file -e "$ref:scripts/soak-result.txt" 2> /dev/null; then
  fail soak "scripts/soak-result.txt is missing (run scripts/record-soak.sh at the release commit)"
else
  soak_text="$(git show "$ref:scripts/soak-result.txt")"
  soak_commit="$(printf '%s\n' "$soak_text" | sed -n 's/^commit: *//p' | head -n 1)"
  soak_seeds="$(printf '%s\n' "$soak_text" | sed -n 's/^seeds: *//p' | head -n 1)"
  soak_steps="$(printf '%s\n' "$soak_text" | sed -n 's/^steps: *//p' | head -n 1)"
  soak_result="$(printf '%s\n' "$soak_text" | sed -n 's/^result: *//p' | head -n 1)"
  if [ -z "$soak_commit" ] || [ "$soak_result" != ok ]; then
    fail soak "scripts/soak-result.txt does not record commit and 'result: ok'"
  elif [ "${soak_seeds:-0}" -lt 20000 ] || [ "${soak_steps:-0}" -lt 600 ]; then
    fail soak "scripts/soak-result.txt seeds/steps ($soak_seeds/$soak_steps) are below 20000/600"
  elif ! soak_full="$(git rev-parse --verify --quiet "$soak_commit^{commit}")"; then
    fail soak "scripts/soak-result.txt commit $soak_commit is not in this repository"
  elif ! git merge-base --is-ancestor "$soak_full" "$ref"; then
    fail soak "scripts/soak-result.txt commit $soak_commit is not an ancestor of the release commit"
  else
    soak_changed="$(git diff --name-only "$soak_full" "$ref" -- \
      crates/base/src crates/core/src crates/io/src crates/wal/src \
      crates/store/src crates/state/src crates/blob/src crates/archive/src \
      crates/cluster/src crates/engine/src crates/runtime/src crates/sim/src | head -n 5)"
    if [ -n "$soak_changed" ]; then
      fail soak "storage/engine/runtime/sim sources changed after $soak_commit: $soak_changed"
    else
      ok soak
    fi
  fi
fi

# conformance: results measured on the release's own history, with no carrier change after.
conf_failed=""
for file in $(git ls-tree --name-only "$ref" scripts/conformance/results/ | grep '\.txt$'); do
  commit="$(git show "$ref:$file" | sed -n 's/^commit: *//p' | head -n 1)"
  if [ -z "$commit" ]; then
    conf_failed="$conf_failed
  $file: names no commit"
    continue
  fi
  full="$(git rev-parse --verify --quiet "$commit^{commit}")" || {
    conf_failed="$conf_failed
  $file: commit $commit is not in this repository"
    continue
  }
  if ! git merge-base --is-ancestor "$full" "$ref"; then
    conf_failed="$conf_failed
  $file: commit $commit is not an ancestor of the release commit"
    continue
  fi
  changed="$(git diff --name-only "$full" "$ref" -- 'protocols/*/src' crates/server/src crates/transport/src | head -n 5)"
  if [ -n "$changed" ]; then
    conf_failed="$conf_failed
  $file: carrier, edge or TLS sources changed after $commit, among them:
$(echo "$changed" | sed 's/^/    /')"
  fi
done
if [ -n "$conf_failed" ]; then
  fail conformance "re-run scripts/conformance/run.sh with CONFORMANCE_REQUIRE=all at the release commit:$conf_failed"
else
  ok conformance
fi

# tag: signed, and naming the checked commit.
if [ -n "$tag" ]; then
  if git tag -v "$tag" > /dev/null 2>&1; then
    ok tag
  else
    fail tag "git tag -v $tag does not verify (sign it with git tag -s)"
  fi
fi

if [ -n "$failed" ]; then
  echo "release-check: FAILED:$failed"
  exit 1
fi
echo "release-check: passed"
