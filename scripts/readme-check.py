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


def decisions_problems(root):
    dec_path = os.path.join(root, "docs", "DECISIONS.md")
    dx_path = os.path.join(root, "docs", "DX_DECISIONS.md")
    if not os.path.isfile(dec_path) and not os.path.isfile(dx_path):
        return []
    dec_text = open(dec_path, encoding="utf-8").read() if os.path.isfile(dec_path) else ""
    dx_text = open(dx_path, encoding="utf-8").read() if os.path.isfile(dx_path) else ""
    defined_d = set(re.findall(r"^\|\s*(D\d+)\s*\|", dec_text, re.M))
    defined_dx = set(re.findall(r"^\|\s*(DX\d+)\s*\|", dec_text + "\n" + dx_text, re.M))

    token_re = re.compile(r"\b(DX?\d+)\b")
    range_re = re.compile(r"\b(DX?)(\d+)\s*(?:to|\.\.=?|–|—|-)\s*\1(\d+)\b")

    files = []
    for top in ("bench", "crates", "ext", "fuzz", "protocols"):
        base = os.path.join(root, top)
        if not os.path.isdir(base):
            continue
        for rdir, dirs, fns in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in ("target", ".git"))
            for fn in sorted(fns):
                if fn.endswith(".rs"):
                    files.append(os.path.join(rdir, fn))
    for fn in sorted(os.listdir(root)):
        if fn.endswith(".md") and os.path.isfile(os.path.join(root, fn)):
            files.append(os.path.join(root, fn))
    docs_dir = os.path.join(root, "docs")
    if os.path.isdir(docs_dir):
        for fn in sorted(os.listdir(docs_dir)):
            if fn.endswith(".md") and os.path.isfile(os.path.join(docs_dir, fn)):
                files.append(os.path.join(docs_dir, fn))

    missing_d = {}
    missing_dx = {}
    for fpath in sorted(files):
        rel = os.path.relpath(fpath, root).replace("\\", "/")
        for lineno, line in enumerate(open(fpath, encoding="utf-8").read().splitlines(), 1):
            site = f"{rel}:{lineno}"
            for m in token_re.finditer(line):
                tok = m.group(1)
                if tok.startswith("DX"):
                    if tok not in defined_dx:
                        missing_dx.setdefault(tok, site)
                elif tok not in defined_d:
                    missing_d.setdefault(tok, site)
            for m in range_re.finditer(line):
                prefix, start, end = m.group(1), int(m.group(2)), int(m.group(3))
                if start <= end and end - start <= 100:
                    for num in range(start, end + 1):
                        tok = f"{prefix}{num}"
                        if prefix == "DX":
                            if tok not in defined_dx:
                                missing_dx.setdefault(tok, site)
                        elif tok not in defined_d:
                            missing_d.setdefault(tok, site)

    found = [
        f"docs/DECISIONS.md has no entry for `{tok}` cited in {missing_d[tok]}"
        for tok in sorted(missing_d, key=lambda t: int(t[1:]))
    ]
    found.extend(
        f"docs/DX_DECISIONS.md has no entry for `{tok}` cited in {missing_dx[tok]}"
        for tok in sorted(missing_dx, key=lambda t: int(t[2:]))
    )
    return found


def license_problems(root):
    found = []
    for pat in ("crates/*", "protocols/*", "ext/*"):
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
            if not os.path.isfile(os.path.join(member_dir, "LICENSE-MIT")):
                rel = os.path.relpath(member_dir, root).replace("\\", "/")
                found.append(f"{rel} is a publishable crate directory missing LICENSE-MIT")
    return sorted(found)


def benchmarks_problems(root):
    bm_path = os.path.join(root, "docs", "BENCHMARKS.md")
    if not os.path.isfile(bm_path):
        return []
    text = open(bm_path, encoding="utf-8").read()
    found = []
    for stale in (
        "was kept outside the repository",
        "which is not reproduced here",
    ):
        if stale in text:
            found.append(f'docs/BENCHMARKS.md still contains stale omission statement "{stale}"')

    cite_re = re.compile(r"bench/results/[A-Za-z0-9_./-]+\.txt")
    lines = text.splitlines()
    tables = []
    in_table = False
    start = 0
    for idx, line in enumerate(lines):
        is_row = line.strip().startswith("|")
        if is_row and not in_table:
            in_table = True
            start = idx
        elif not is_row and in_table:
            in_table = False
            tables.append((start, idx - 1))
    if in_table:
        tables.append((start, len(lines) - 1))

    for t_idx, (t_start, t_end) in enumerate(tables):
        ctx_start = t_start
        prev_end = tables[t_idx - 1][1] if t_idx > 0 else -1
        while ctx_start - 1 > prev_end:
            ctx_start -= 1
            if lines[ctx_start].startswith("#"):
                break
        ctx_end = t_end
        next_start = tables[t_idx + 1][0] if t_idx + 1 < len(tables) else len(lines)
        while ctx_end + 1 < next_start:
            if lines[ctx_end + 1].startswith("#"):
                break
            ctx_end += 1
        context = "\n".join(lines[ctx_start:t_start] + lines[t_end + 1 : ctx_end + 1])
        if not cite_re.search(context):
            found.append(
                f"docs/BENCHMARKS.md:{t_start + 1}: table does not cite a raw output file under `bench/results/*.txt`"
            )

    cited = sorted(set(cite_re.findall(text)))
    for rel in cited:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            found.append(f"docs/BENCHMARKS.md cites missing raw output file `{rel}`")
        elif os.path.getsize(full) == 0:
            found.append(f"docs/BENCHMARKS.md cites empty raw output file `{rel}`")
    return found


def todo_problems(root):
    todo_path = os.path.join(root, "TODO.md")
    if not os.path.isfile(todo_path):
        return []
    lines = open(todo_path, encoding="utf-8").read().splitlines()
    found = []
    item_re = re.compile(r"^\s*\d+\.\s+\*\*")
    issue_re = re.compile(r"(?<![A-Za-z0-9_])#\d+\b")
    idx = 0
    while idx < len(lines):
        if not item_re.match(lines[idx]):
            idx += 1
            continue
        start = idx
        idx += 1
        while idx < len(lines) and not item_re.match(lines[idx]) and not lines[idx].startswith("#"):
            idx += 1
        block = "\n".join(lines[start:idx])
        if not issue_re.search(block):
            label = lines[start].strip()
            found.append(f"TODO.md:{start + 1}: numbered item lacks a `#<issue>` link: {label}")
    return found


def layer_check_problems(root, run_self_test=False):
    script = os.path.join(root, "scripts", "layer-check.py")
    if not os.path.isfile(script):
        return []
    cmd = [sys.executable, "-B", script]
    if run_self_test:
        if "--self-test" not in open(script, encoding="utf-8").read():
            return []
        cmd.append("--self-test")
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    if proc.returncode == 0:
        return []
    detail = (proc.stdout + proc.stderr).strip() or f"exit {proc.returncode}"
    mode = " --self-test" if run_self_test else ""
    return [f"scripts/layer-check.py{mode} failed: {detail}"]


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
    found.extend(decisions_problems(root))
    found.extend(license_problems(root))
    found.extend(benchmarks_problems(root))
    found.extend(todo_problems(root))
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
        lic_errs = license_problems(tmp)
        assert any("crates/alpha" in e for e in lic_errs), f"got {lic_errs}"
        assert not any("crates/unpub" in e for e in lic_errs), f"unexpected unpub error: {lic_errs}"
        open(os.path.join(tmp, "crates", "alpha", "LICENSE-MIT"), "w", encoding="utf-8").write(
            "MIT License\n"
        )
        assert license_problems(tmp) == [], f"got {license_problems(tmp)}"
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
        assert fuzz_doc_problems(tmp, "2 fuzz targets (seed-checked on every gate)\n") == []

        # Verify decisions_problems catches missing direct D<n>, missing direct DX<n>,
        # prose-only non-table DX<n>, and missing range-interior DX<n>.
        os.makedirs(os.path.join(tmp, "crates", "alpha", "src"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "crates", "zero-rs", "docs"), exist_ok=True)
        open(
            os.path.join(tmp, "crates", "zero-rs", "docs", "README.md"),
            "w",
            encoding="utf-8",
        ).write("Redirect stub mentioning DX99999.\n")
        open(
            os.path.join(tmp, "crates", "alpha", "src", "lib.rs"),
            "w",
            encoding="utf-8",
        ).write("// D1 D2 DX10001 DX10002 DX15012 to DX15015\n")
        open(os.path.join(tmp, "docs", "DECISIONS.md"), "w", encoding="utf-8").write(
            "| D1 | `fuzz_alpha` 1,100,000; `fuzz_beta` (seed-checked) | ok |\n"
            "See DX10002 in prose only.\n"
        )
        open(os.path.join(tmp, "docs", "DX_DECISIONS.md"), "w", encoding="utf-8").write(
            "| DX15012 | first | ok |\n"
            "| DX15013 | second | ok |\n"
            "| DX15015 | fourth | ok |\n"
        )
        d_errs = decisions_problems(tmp)
        assert any("`D2`" in e for e in d_errs), f"expected missing D2, got {d_errs}"
        assert any("`DX10001`" in e for e in d_errs), f"expected missing DX10001, got {d_errs}"
        assert any("`DX10002`" in e for e in d_errs), f"expected prose-only DX10002, got {d_errs}"
        assert any("`DX15014`" in e for e in d_errs), f"expected missing DX15014, got {d_errs}"
        assert not any("`DX99999`" in e for e in d_errs), f"stub should be skipped, got {d_errs}"
        open(os.path.join(tmp, "docs", "DECISIONS.md"), "w", encoding="utf-8").write(
            "| D1 | `fuzz_alpha` 1,100,000; `fuzz_beta` (seed-checked) | ok |\n"
            "| D2 | second | ok |\n"
        )
        open(os.path.join(tmp, "docs", "DX_DECISIONS.md"), "w", encoding="utf-8").write(
            "| DX10001 | a | ok |\n"
            "| DX10002 | b | ok |\n"
            "| DX15012 | first | ok |\n"
            "| DX15013 | second | ok |\n"
            "| DX15014 | third | ok |\n"
            "| DX15015 | fourth | ok |\n"
        )
        assert decisions_problems(tmp) == [], f"got {decisions_problems(tmp)}"

        # Verify benchmarks_problems requires raw output citations and existing non-empty files.
        open(os.path.join(tmp, "docs", "BENCHMARKS.md"), "w", encoding="utf-8").write(
            "# Benchmarks\n\n## Run\n\n| a | b |\n|---|---|\n| 1 | 2 |\n"
        )
        b_errs = benchmarks_problems(tmp)
        assert any("does not cite a raw output file" in e for e in b_errs), f"got {b_errs}"
        open(os.path.join(tmp, "docs", "BENCHMARKS.md"), "w", encoding="utf-8").write(
            "# Benchmarks\n\nRaw output: `bench/results/run/out.txt`.\n\n| a | b |\n|---|---|\n| 1 | 2 |\n"
            "The raw output was kept outside the repository.\n"
        )
        b_errs = benchmarks_problems(tmp)
        assert any("missing raw output file" in e for e in b_errs), f"got {b_errs}"
        assert any("stale omission statement" in e for e in b_errs), f"got {b_errs}"
        os.makedirs(os.path.join(tmp, "bench", "results", "run"), exist_ok=True)
        open(os.path.join(tmp, "bench", "results", "run", "out.txt"), "w", encoding="utf-8").write(
            ""
        )
        b_errs = benchmarks_problems(tmp)
        assert any("empty raw output file" in e for e in b_errs), f"got {b_errs}"
        open(os.path.join(tmp, "bench", "results", "run", "out.txt"), "w", encoding="utf-8").write(
            "ok\n"
        )
        open(os.path.join(tmp, "docs", "BENCHMARKS.md"), "w", encoding="utf-8").write(
            "# Benchmarks\n\nRaw output: `bench/results/run/out.txt`.\n\n| a | b |\n|---|---|\n| 1 | 2 |\n"
        )
        assert benchmarks_problems(tmp) == [], f"got {benchmarks_problems(tmp)}"

        # Verify todo_problems requires every numbered bold item to link #<issue>.
        open(os.path.join(tmp, "TODO.md"), "w", encoding="utf-8").write(
            "# To do\n\n## Section\n\n"
            "1. **First item.** Details.\n\n   Follow-up line (#384).\n"
            "2. **Second item.** Missing issue link.\n"
        )
        t_errs = todo_problems(tmp)
        assert len(t_errs) == 1 and "Second item" in t_errs[0], f"got {t_errs}"
        open(os.path.join(tmp, "TODO.md"), "w", encoding="utf-8").write(
            "# To do\n\n## Section\n\n"
            "1. **First item.** Details.\n\n   Follow-up line (#384).\n"
            "2. **Second item.** Linked (#385).\n"
        )
        assert todo_problems(tmp) == [], f"got {todo_problems(tmp)}"

        # Verify layer_check_problems handles missing, passing, and failing scripts.
        assert layer_check_problems(tmp) == []
        os.makedirs(os.path.join(tmp, "scripts"), exist_ok=True)
        lc = os.path.join(tmp, "scripts", "layer-check.py")
        open(lc, "w", encoding="utf-8").write("import sys\nprint('bad layer')\nsys.exit(1)\n")
        assert layer_check_problems(tmp), "expected layer-check failure"
        assert layer_check_problems(tmp, run_self_test=True) == []
        open(lc, "w", encoding="utf-8").write(
            "import sys\nif '--self-test' in sys.argv: sys.exit(1)\nsys.exit(0)\n"
        )
        assert layer_check_problems(tmp) == []
        assert layer_check_problems(tmp, run_self_test=True), "expected layer-check --self-test failure"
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
    root = os.path.abspath(args.root)
    if args.self_test:
        rc = self_test()
        found = layer_check_problems(root, run_self_test=True)
        for problem in found:
            print(f"error: {problem}")
        return 1 if (rc or found) else 0
    found = problems(root, require_fresh_bench=args.require_fresh_bench)
    found.extend(layer_check_problems(root))
    for problem in found:
        print(f"error: {problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
