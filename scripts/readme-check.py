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
import os
import re
import sys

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
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=os.path.join(os.path.dirname(__file__), ".."))
    found = problems(os.path.abspath(parser.parse_args().root))
    for problem in found:
        print(f"error: {problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
