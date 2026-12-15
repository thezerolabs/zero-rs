#!/usr/bin/env python3
"""Checks that README.md says the release the workspace is at, and that its links work where it
is shown.

README.md is shown twice: on GitHub, from the root of the repository, and on crates.io and
docs.rs, as the README of the `zero-rs` crate (crates/zero-rs/Cargo.toml, `readme`). crates.io
resolves a relative link against the crate's own directory, crates/zero-rs/, where no file of the
root is, so a relative link that works on GitHub is broken there. Checks:

  1. The README says "Version <v> is the current release.", where <v> is the `version` of
     `[workspace.package]` in Cargo.toml.
  2. Every dependency line that names `zero-rs` with a version asks for that release's
     `<major>.<minor>`.
  3. Every link and image is absolute (`http://`, `https://`, `mailto:`) or an anchor (`#...`).
  4. Every link into this repository's files on its default branch names a file that is there.

  scripts/readme-check.py [--root <dir>]

Prints what it finds wrong and exits 1, or exits 0 when nothing is.
"""

import argparse
import glob
import os
import re
import shutil
import sys
import tempfile

REPOSITORY = "https://github.com/thezerolabs/zero-rs/blob/develop/"


def workspace_version(root):
    text = open(os.path.join(root, "Cargo.toml"), encoding="utf-8").read()
    section = re.search(r"^\[workspace\.package\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M)
    if not section:
        raise SystemExit("readme-check: Cargo.toml has no [workspace.package]")
    version = re.search(r'^version\s*=\s*"([^"]+)"', section.group(1), re.M)
    if not version:
        raise SystemExit("readme-check: [workspace.package] in Cargo.toml has no version")
    return version.group(1)


def publishable_crates(root):
    text = open(os.path.join(root, "Cargo.toml"), encoding="utf-8").read()
    ws = re.search(r"^\[workspace\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M)
    if not ws:
        raise SystemExit("readme-check: Cargo.toml has no [workspace]")
    members_match = re.search(r"^members\s*=\s*\[(.*?)\]", ws.group(1), re.S | re.M)
    if not members_match:
        raise SystemExit("readme-check: [workspace] in Cargo.toml has no members")
    patterns = re.findall(r'"([^"]+)"', members_match.group(1))
    crates = []
    for pat in patterns:
        for member_dir in sorted(glob.glob(os.path.join(root, pat))):
            manifest = os.path.join(member_dir, "Cargo.toml")
            if not os.path.isfile(manifest):
                continue
            mtext = open(manifest, encoding="utf-8").read()
            pkg = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", mtext, re.S | re.M)
            if not pkg:
                continue
            if re.search(r"^publish\s*=\s*false\b", pkg.group(1), re.M):
                continue
            name = re.search(r'^name\s*=\s*"([^"]+)"', pkg.group(1), re.M)
            if name:
                crates.append(name.group(1))
    return sorted(set(crates))


def security_problems(root):
    sec_path = os.path.join(root, "SECURITY.md")
    if not os.path.isfile(sec_path):
        return ["SECURITY.md is missing"]
    sec_text = open(sec_path, encoding="utf-8").read()
    mentioned = set(re.findall(r"`([a-z0-9_-]+)`", sec_text))
    found = []
    for crate in publishable_crates(root):
        if crate not in mentioned:
            found.append(f"SECURITY.md does not name publishable workspace crate `{crate}`")
    return found


def durable_row_problems(text):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 3 or not cells[1].startswith("disk,"):
            continue
        log_col = cells[1]
        if "fsync" in log_col and "full flush" not in log_col:
            need = ("--sync os", "not power-loss safe", "virtual disk", "write-back cache")
        else:
            need = ("F_FULLFSYNC", "fdatasync", "power-loss safe", "virtual disk", "write-back cache")
        missing = [token for token in need if token not in log_col]
        if missing:
            found.append(
                f"README.md:{number}: durable benchmark row omits {missing} in Log column"
            )
    return found


def problems(root):
    version = workspace_version(root)
    major, minor = version.split(".")[:2]
    wanted = f"{major}.{minor}"
    text = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    found = []
    if f"Version {version} is the current release." not in text:
        found.append(f'README.md does not say "Version {version} is the current release."')
    for number, line in enumerate(text.splitlines(), 1):
        dependency = re.match(r'\s*zero-rs\s*=\s*(?:"([^"]+)"|\{.*?version\s*=\s*"([^"]+)")', line)
        if dependency:
            asked = dependency.group(1) or dependency.group(2)
            if asked != wanted:
                found.append(f'README.md:{number}: asks for zero-rs "{asked}", not "{wanted}"')
        for target in re.findall(r"\]\(([^)\s]+)\)", line):
            if not re.match(r"(https?://|mailto:|#)", target):
                found.append(
                    f"README.md:{number}: the link {target} is relative, and broken on crates.io"
                )
            elif target.startswith(REPOSITORY):
                path = target[len(REPOSITORY) :].split("#")[0]
                if not os.path.exists(os.path.join(root, path)):
                    found.append(f"README.md:{number}: the link {target} names no file here")
    found.extend(durable_row_problems(text))
    found.extend(security_problems(root))
    return found


def self_test():
    tmp = tempfile.mkdtemp(prefix="zr-readme-check-")
    try:
        os.makedirs(os.path.join(tmp, "crates", "alpha"))
        os.makedirs(os.path.join(tmp, "crates", "unpub"))
        open(os.path.join(tmp, "Cargo.toml"), "w", encoding="utf-8").write(
            '[workspace]\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "0.4.0"\n'
        )
        open(os.path.join(tmp, "crates", "alpha", "Cargo.toml"), "w", encoding="utf-8").write(
            '[package]\nname = "zero-rs-alpha"\nversion = "0.4.0"\n'
        )
        open(os.path.join(tmp, "crates", "unpub", "Cargo.toml"), "w", encoding="utf-8").write(
            '[package]\nname = "zero-rs-unpub"\nversion = "0.4.0"\npublish = false\n'
        )
        open(os.path.join(tmp, "README.md"), "w", encoding="utf-8").write(
            'Version 0.4.0 is the current release.\nzero-rs = "0.4"\n'
        )
        open(os.path.join(tmp, "SECURITY.md"), "w", encoding="utf-8").write("# Security\n")
        errs = problems(tmp)
        assert any("`zero-rs-alpha`" in e for e in errs), f"expected missing alpha error, got {errs}"
        assert not any("`zero-rs-unpub`" in e for e in errs), f"unexpected unpub error: {errs}"
        open(os.path.join(tmp, "SECURITY.md"), "w", encoding="utf-8").write(
            "# Security\nIn scope: `zero-rs-alpha`.\n"
        )
        assert problems(tmp) == [], f"expected clean problems(), got {problems(tmp)}"
        open(os.path.join(tmp, "README.md"), "w", encoding="utf-8").write(
            'Version 0.4.0 is the current release.\nzero-rs = "0.4"\n'
            "| one caller | disk, `fsync` | 1/s | 1 µs | 1 µs | 1/s | 1 µs | 1 µs |\n"
        )
        errs = problems(tmp)
        assert any("durable benchmark row omits" in e for e in errs), (
            f"expected durable row check failure, got {errs}"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=os.path.join(os.path.dirname(__file__), ".."))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    found = problems(os.path.abspath(args.root))
    for problem in found:
        print(f"error: {problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
