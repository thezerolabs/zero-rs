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
import subprocess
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


def all_workspace_crates(root):
    text = open(os.path.join(root, "Cargo.toml"), encoding="utf-8").read()
    ws = re.search(r"^\[workspace\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M)
    if not ws:
        return []
    members_match = re.search(r"^members\s*=\s*\[(.*?)\]", ws.group(1), re.S | re.M)
    patterns = re.findall(r'"([^"]+)"', members_match.group(1)) if members_match else []
    crates = []
    for pat in patterns + ["fuzz"]:
        for member_dir in sorted(glob.glob(os.path.join(root, pat))):
            manifest = os.path.join(member_dir, "Cargo.toml")
            if not os.path.isfile(manifest):
                continue
            mtext = open(manifest, encoding="utf-8").read()
            pkg = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", mtext, re.S | re.M)
            if not pkg:
                continue
            name = re.search(r'^name\s*=\s*"([^"]+)"', pkg.group(1), re.M)
            if name:
                crates.append(name.group(1))
    return sorted(set(crates))


def formats_problems(root):
    fmt_path = os.path.join(root, "docs", "FORMATS.md")
    if not os.path.isfile(fmt_path):
        return []
    fmt_text = open(fmt_path, encoding="utf-8").read()
    found = []
    if "| 0.2 | 0.3.1 |" not in fmt_text:
        found.append("docs/FORMATS.md table header does not include the `0.3.1` release column")
    if "nothing uses it yet" in fmt_text or "nothing\n  uses that store yet" in fmt_text:
        found.append("docs/FORMATS.md still claims Format 4 `.rseg` is unused")

    corpus = [fmt_text]
    for linked in set(re.findall(r"\]\(([A-Z0-9_]+\.md)\)", fmt_text)):
        lpath = os.path.join(root, "docs", linked)
        if os.path.isfile(lpath):
            corpus.append(open(lpath, encoding="utf-8").read())
    combined = "\n".join(corpus)

    for top in ("crates", "ext", "protocols"):
        base = os.path.join(root, top)
        if not os.path.isdir(base):
            continue
        for rdir, _, files in os.walk(base):
            if os.path.basename(rdir) == "tests" or "/tests/" in rdir.replace("\\", "/"):
                continue
            for fn in files:
                if not fn.endswith(".rs"):
                    continue
                fpath = os.path.join(rdir, fn)
                src = open(fpath, encoding="utf-8").read()
                for m in re.finditer(r'b"(ZR[A-Za-z0-9_]{2,12})', src):
                    prefix = m.group(1)
                    if prefix not in combined:
                        rel = os.path.relpath(fpath, root)
                        found.append(
                            f"docs/FORMATS.md (and linked docs) omits magic `{prefix}` from {rel}"
                        )
    return sorted(set(found))


def guarantees_problems(root):
    guar_path = os.path.join(root, "docs", "GUARANTEES.md")
    if not os.path.isfile(guar_path):
        return []
    guar_text = open(guar_path, encoding="utf-8").read()
    found = []
    for stale in (
        "A group's membership is fixed",
        "A group has no blob store",
        "since no revocation is checked",
    ):
        if stale in guar_text:
            found.append(f'docs/GUARANTEES.md still contains stale statement "{stale}"')

    cluster_src = os.path.join(root, "crates", "cluster", "src")
    if os.path.isdir(cluster_src):
        cited = set()
        for rdir, _, files in os.walk(cluster_src):
            for fn in files:
                if not fn.endswith(".rs"):
                    continue
                src = open(os.path.join(rdir, fn), encoding="utf-8").read()
                for m in re.finditer(r"\bR(\d+)\b", src):
                    cited.add(int(m.group(1)))
        for num in sorted(cited):
            if not re.search(rf"\*\*R{num}\b", guar_text):
                found.append(
                    f"docs/GUARANTEES.md does not define rule `R{num}` cited in crates/cluster/src"
                )
    return found


def architecture_problems(root):
    arch_path = os.path.join(root, "docs", "ARCHITECTURE.md")
    if not os.path.isfile(arch_path):
        return []
    arch_text = open(arch_path, encoding="utf-8").read()
    found = []
    for crate in all_workspace_crates(root):
        short = crate[len("zero-rs-") :] if crate.startswith("zero-rs-") else crate
        if crate not in arch_text and not re.search(rf"\b{re.escape(short)}\b", arch_text):
            found.append(f"docs/ARCHITECTURE.md does not name workspace crate `{crate}`")
    docs_dir = os.path.join(root, "docs")
    if os.path.isdir(docs_dir):
        for entry in sorted(os.listdir(docs_dir)):
            if entry.endswith(".md") and entry != "ARCHITECTURE.md":
                if entry not in arch_text:
                    found.append(f"docs/ARCHITECTURE.md does not name `docs/{entry}`")
    fuzz_dir = os.path.join(root, "fuzz", "fuzz_targets")
    if os.path.isdir(fuzz_dir):
        fuzz_count = len([f for f in os.listdir(fuzz_dir) if f.endswith(".rs")])
        if f"{fuzz_count} fuzz targets" not in arch_text:
            found.append(
                f"docs/ARCHITECTURE.md does not state the current `{fuzz_count} fuzz targets` count"
            )
    return found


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


MONTHS_RE = (
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
)


def previous_release_tag(root, current_version):
    git_dir = os.path.join(root, ".git")
    if not os.path.exists(git_dir):
        return None
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "tag", "--list", "v[0-9]*.[0-9]*.[0-9]*"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return None

    def parse_ver(tag):
        m = re.match(r"^v(\d+)\.(\d+)\.(\d+)$", tag.strip())
        return tuple(int(x) for x in m.groups()) if m else None

    cur_tuple = parse_ver(f"v{current_version}")
    candidates = []
    for raw in out.splitlines():
        vt = parse_ver(raw)
        if vt is not None and (cur_tuple is None or vt <= cur_tuple):
            candidates.append((vt, raw.strip()))
    if not candidates:
        return None
    candidates.sort()
    # If `v<current_version>` is already tagged, compare against the tag before it when present
    # or itself when developing post-tag commits.
    if cur_tuple is not None and candidates[-1][0] == cur_tuple and len(candidates) >= 2:
        return candidates[-2][1]
    return candidates[-1][1]


def commit_is_strict_ancestor(root, older_commit, newer_ref):
    try:
        rc_anc = subprocess.call(
            ["git", "-C", root, "merge-base", "--is-ancestor", older_commit, newer_ref],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if rc_anc != 0:
            return False
        older_sha = subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--verify", f"{older_commit}^{{commit}}"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        newer_sha = subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--verify", f"{newer_ref}^{{commit}}"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return older_sha != newer_sha
    except Exception:
        return False


def performance_section_problems(root, text, version, require_fresh_commit=False):
    m = re.search(r"^## Performance\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    if not m:
        return []
    sec = m.group(1)
    found = []
    commits = re.findall(r"commit `([0-9a-f]{7,40})`", sec)
    if not commits:
        found.append(
            "README.md: ## Performance does not name the measured commit (`commit `<sha>``)"
        )
    has_date = bool(
        re.search(rf"\b\d{{1,2}}\s+{MONTHS_RE}\s+20\d{{2}}\b", sec)
        or re.search(r"\b20\d{2}-\d{2}-\d{2}\b", sec)
    )
    if not has_date:
        found.append("README.md: ## Performance does not name the measurement date")
    if "clock" not in sec.lower():
        found.append("README.md: ## Performance does not state the closed-loop clock placement")

    if commits:
        table_commit = commits[-1]
        prev_tag = previous_release_tag(root, version)
        if prev_tag and commit_is_strict_ancestor(root, table_commit, prev_tag):
            disclosed = "not yet been measured on quiet reference hardware" in sec
            if require_fresh_commit or not disclosed:
                found.append(
                    f"README.md: ## Performance table commit `{table_commit}` is older than "
                    f"previous release tag `{prev_tag}` without a fresh post-tag benchmark run"
                )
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


def fuzz_doc_problems(root, readme_text):
    fuzz_dir = os.path.join(root, "fuzz", "fuzz_targets")
    if not os.path.isdir(fuzz_dir):
        return []
    targets = sorted(f[:-3] for f in os.listdir(fuzz_dir) if f.endswith(".rs"))
    if not targets:
        return []
    found = []
    fuzz_count = len(targets)
    if f"{fuzz_count} fuzz targets" not in readme_text:
        found.append(f"README.md does not state the current `{fuzz_count} fuzz targets` count")
    dec_path = os.path.join(root, "docs", "DECISIONS.md")
    dec_text = open(dec_path, encoding="utf-8").read() if os.path.isfile(dec_path) else ""
    if dec_text:
        for target in targets:
            if target not in dec_text:
                found.append(f"docs/DECISIONS.md does not name fuzz target `{target}`")
    if re.search(r"each verified past\s+1(?:M|,000,000)\s+inputs", readme_text):
        for target in targets:
            m = re.search(rf"`{re.escape(target)}`\s+([\d,]+)", dec_text)
            ran = int(m.group(1).replace(",", "")) if m else 0
            if ran < 1_000_000:
                found.append(
                    f"README.md claims every fuzz target is verified past 1M inputs, "
                    f"but docs/DECISIONS.md lacks a >= 1,000,000 run record for `{target}`"
                )
    return found


def state_store_problems(root):
    st_path = os.path.join(root, "docs", "STATE_STORE.md")
    if not os.path.isfile(st_path):
        return []
    st_text = open(st_path, encoding="utf-8").read()
    found = []
    if re.search(r"validated by comparative benchmarks against\s+`?redb`?", st_text):
        lock_path = os.path.join(root, "Cargo.lock")
        has_redb = os.path.isfile(lock_path) and 'name = "redb"' in open(
            lock_path, encoding="utf-8"
        ).read()
        if not has_redb:
            found.append(
                "docs/STATE_STORE.md claims comparative benchmarks against `redb` without `redb` in Cargo.lock"
            )
    for row_prefix in (
        "| **1. In-memory command**",
        "| **3. Replica apply and replay**",
        "| **7. Restart (state 10× cache)**",
    ):
        row = next(
            (ln for ln in st_text.splitlines() if ln.strip().startswith(row_prefix)),
            None,
        )
        if row is not None and "BENCHMARKS.md" not in row:
            found.append(
                f"docs/STATE_STORE.md row `{row_prefix}` must cite measured figures in `BENCHMARKS.md`"
            )
    return found


def problems(root, require_fresh_bench=False):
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
    found.extend(performance_section_problems(root, text, version, require_fresh_bench))
    found.extend(security_problems(root))
    found.extend(architecture_problems(root))
    found.extend(formats_problems(root))
    found.extend(guarantees_problems(root))
    found.extend(state_store_problems(root))
    found.extend(fuzz_doc_problems(root, text))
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

        # Verify ## Performance commit, date, clock, and previous-release-tag checks.
        open(os.path.join(tmp, "README.md"), "w", encoding="utf-8").write(
            'Version 0.4.0 is the current release.\nzero-rs = "0.4"\n\n## Performance\n\nNo attribution.\n'
        )
        errs = problems(tmp)
        assert any("does not name the measured commit" in e for e in errs), f"got {errs}"
        assert any("does not name the measurement date" in e for e in errs), f"got {errs}"
        assert any("clock placement" in e for e in errs), f"got {errs}"

        subprocess.check_call(["git", "-C", tmp, "init", "-q"])
        subprocess.check_call(["git", "-C", tmp, "config", "user.email", "test@example.invalid"])
        subprocess.check_call(["git", "-C", tmp, "config", "user.name", "Test"])
        subprocess.check_call(["git", "-C", tmp, "add", "."])
        subprocess.check_call(["git", "-C", tmp, "commit", "-q", "-m", "old bench"])
        old_sha = subprocess.check_output(
            ["git", "-C", tmp, "rev-parse", "--short=7", "HEAD"], text=True
        ).strip()
        open(os.path.join(tmp, "Cargo.toml"), "a", encoding="utf-8").write("\n")
        subprocess.check_call(["git", "-C", tmp, "add", "Cargo.toml"])
        subprocess.check_call(["git", "-C", tmp, "commit", "-q", "-m", "release 0.3.1"])
        subprocess.check_call(["git", "-C", tmp, "tag", "v0.3.1"])

        open(os.path.join(tmp, "README.md"), "w", encoding="utf-8").write(
            f'Version 0.4.0 is the current release.\nzero-rs = "0.4"\n\n## Performance\n\n'
            f"Measured on 30 November 2026 at commit `{old_sha}` with closed-loop clock notes.\n"
        )
        errs = problems(tmp)
        assert any("older than previous release tag `v0.3.1`" in e for e in errs), f"got {errs}"

        # Verify GUARANTEES.md stale-statement and cluster R-rule coverage check.
        os.makedirs(os.path.join(tmp, "docs"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "crates", "cluster", "src"), exist_ok=True)
        open(os.path.join(tmp, "crates", "cluster", "src", "lib.rs"), "w", encoding="utf-8").write(
            "// enforces R4 and R8\n"
        )
        open(os.path.join(tmp, "docs", "GUARANTEES.md"), "w", encoding="utf-8").write(
            "- **A group's membership is fixed.**\n- **R4 (adoption).** Defined.\n"
        )
        g_errs = guarantees_problems(tmp)
        assert any("A group's membership is fixed" in e for e in g_errs), f"got {g_errs}"
        assert any("does not define rule `R8`" in e for e in g_errs), f"got {g_errs}"
        open(os.path.join(tmp, "docs", "GUARANTEES.md"), "w", encoding="utf-8").write(
            "- **R4 (adoption).** Defined.\n- **R8 (views).** Defined.\n"
        )
        assert guarantees_problems(tmp) == [], f"expected clean guarantees_problems, got {guarantees_problems(tmp)}"
        open(os.path.join(tmp, "docs", "STATE_STORE.md"), "w", encoding="utf-8").write(
            "All targets and estimates are validated by comparative benchmarks against `redb`.\n"
        )
        assert any("redb" in e for e in state_store_problems(tmp)), f"got {state_store_problems(tmp)}"
        open(os.path.join(tmp, "docs", "STATE_STORE.md"), "w", encoding="utf-8").write(
            "Comparative benchmarks against `redb` have not yet been run (#517).\n"
        )
        assert state_store_problems(tmp) == []
        os.makedirs(os.path.join(tmp, "fuzz", "fuzz_targets"), exist_ok=True)
        for ft in ("fuzz_alpha", "fuzz_beta"):
            open(os.path.join(tmp, "fuzz", "fuzz_targets", f"{ft}.rs"), "w", encoding="utf-8").write("")
        open(os.path.join(tmp, "docs", "DECISIONS.md"), "w", encoding="utf-8").write(
            "| D1 | `fuzz_alpha` 1,100,000 | ok |\n"
        )
        f_errs = fuzz_doc_problems(tmp, "2 fuzz targets (each verified past 1M inputs)\n")
        assert any("does not name fuzz target `fuzz_beta`" in e for e in f_errs), f"got {f_errs}"
        assert any("lacks a >= 1,000,000 run record for `fuzz_beta`" in e for e in f_errs), f"got {f_errs}"
        open(os.path.join(tmp, "docs", "DECISIONS.md"), "w", encoding="utf-8").write(
            "| D1 | `fuzz_alpha` 1,100,000; `fuzz_beta` (seed-checked) | ok |\n"
        )
        assert fuzz_doc_problems(tmp, "2 fuzz targets (seed-checked on every gate)\n") == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=os.path.join(os.path.dirname(__file__), ".."))
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--require-fresh-bench",
        action="store_true",
        help="fail even when historical benchmark disclosure is present if table commit predates previous release tag",
    )
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    found = problems(os.path.abspath(args.root), require_fresh_bench=args.require_fresh_bench)
    for problem in found:
        print(f"error: {problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
