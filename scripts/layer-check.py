#!/usr/bin/env python3
"""Checks workspace layer topology against CONTRIBUTING.md Rule 3 and scans Rule-1 crates.

Checks:
  1. Using `cargo metadata --no-deps --format-version 1`, verifies the non-dev
     workspace dependency graph (including optional dependencies) is acyclic,
     every edge points strictly downward, and computes topological layer height:
     height(c) = 0 for leaves, 1 + max(height(dep)) otherwise.
  2. Parses CONTRIBUTING.md Rule 3's layer list and fails if any workspace crate
     is omitted, duplicated, unknown, or assigned to the wrong layer.
  3. Verifies `zero-rs-client` is layer 3 with non-optional dependencies only and
     layer 6 when optional `dir`/`archive` dependencies are included.
  4. Scans Rule-1 crate source trees (`crates/{core,engine,cluster,gateway,wire}/src`
     and `protocols/*/src`) outside `#[cfg(test)]` items and comments/strings for:
       - `std::fs`
       - `std::net` (except pure address value types in `conn.rs` / `members.rs`)
       - `std::thread` (except `std::thread::park_timeout` in `log.rs` / `engine.rs`)
       - `std::time::Instant`, `std::time::SystemTime`
       - `SystemRandom`, `OsEntropy` (except `crates/wire/src/crypto.rs` per D877
         and `crates/engine/src/table.rs` per D611)

Usage:
  python3 -B scripts/layer-check.py [--root <dir>]
  python3 -B scripts/layer-check.py --self-test
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys

RULE_1_DIRS = [
    "crates/core/src",
    "crates/engine/src",
    "crates/cluster/src",
    "crates/gateway/src",
    "crates/wire/src",
]

RNG_ALLOWLIST = {
    "crates/wire/src/crypto.rs",   # D877: aws-lc-rs internal RNG (SystemRandom)
    "crates/engine/src/table.rs",  # D611: once-per-process table_seed() (OsEntropy)
}

NET_ADDR_TYPES = {
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
}

NET_ADDR_ALLOWLIST = {
    "crates/gateway/src/conn.rs",
    "crates/cluster/src/members.rs",
}

THREAD_PARK_ALLOWLIST = {
    "crates/core/src/log.rs",
    "crates/engine/src/engine.rs",
}


def load_workspace_metadata(root):
    manifest = os.path.join(root, "Cargo.toml")
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", manifest],
        text=True,
    )
    meta = json.loads(out)
    return {pkg["name"]: pkg for pkg in meta["packages"]}


def build_dep_graph(pkgs, include_optional=True):
    ws = set(pkgs.keys())
    graph = {}
    for name, pkg in pkgs.items():
        deps = set()
        for dep in pkg.get("dependencies", []):
            if dep.get("kind") is not None:
                continue
            if dep["name"] not in ws:
                continue
            if not include_optional and dep.get("optional", False):
                continue
            deps.add(dep["name"])
        graph[name] = sorted(deps)
    return graph


def compute_heights(graph):
    """Returns (heights, problems), explicitly detecting cycles and upward edges."""
    state = {}  # 0/missing = unvisited, 1 = visiting, 2 = done
    stack = []
    cycles = []

    def dfs(node):
        state[node] = 1
        stack.append(node)
        for dep in graph.get(node, ()):
            st = state.get(dep, 0)
            if st == 1:
                idx = stack.index(dep)
                cycles.append(" -> ".join(stack[idx:] + [dep]))
            elif st == 0:
                dfs(dep)
        stack.pop()
        state[node] = 2

    for name in sorted(graph):
        if state.get(name, 0) == 0:
            dfs(name)

    if cycles:
        return {}, [f"dependency cycle detected: {c}" for c in cycles]

    memo = {}

    def height(node):
        if node in memo:
            return memo[node]
        deps = graph.get(node, ())
        h = 0 if not deps else 1 + max(height(d) for d in deps)
        memo[node] = h
        return h

    heights = {name: height(name) for name in sorted(graph)}
    problems = []
    for name, deps in sorted(graph.items()):
        for dep in deps:
            if heights[dep] >= heights[name]:
                problems.append(
                    f"dependency points upward or sideways: {name} (L{heights[name]}) -> "
                    f"{dep} (L{heights[dep]})"
                )
    return heights, problems


def normalize_crate_name(raw):
    if raw == "zero-rs" or raw.startswith("zero-rs-"):
        return raw
    return f"zero-rs-{raw}"


def parse_contributing_layers(text):
    """Parses Rule 3 layer lines from CONTRIBUTING.md. Returns (declared, problems)."""
    m_start = re.search(r"^\s*3\.\s+\*\*Dependencies point down\.\*\*", text, re.M)
    if not m_start:
        return {}, ["CONTRIBUTING.md: could not locate Rule 3 ('Dependencies point down.')"]
    rest = text[m_start.start():]
    m_end = re.search(r"^\s*4\.\s+", rest, re.M)
    section = rest[:m_end.start()] if m_end else rest

    declared = {}
    problems = []
    line_re = re.compile(r"^\s*-\s*Layer\s+(\d+):\s*(.+?)\s*$", re.M)
    matches = list(line_re.finditer(section))
    if not matches:
        return {}, ["CONTRIBUTING.md: Rule 3 contains no '- Layer <N>: ...' entries"]

    for m in matches:
        layer = int(m.group(1))
        body = m.group(2)
        names = re.findall(r"`([^`]+)`", body)
        if not names:
            problems.append(f"CONTRIBUTING.md: Layer {layer} lists no backticked crate names")
            continue
        for raw in names:
            crate = normalize_crate_name(raw)
            if crate in declared:
                problems.append(
                    f"CONTRIBUTING.md: crate {crate} duplicated in Layer {declared[crate]} "
                    f"and Layer {layer}"
                )
            else:
                declared[crate] = layer
    return declared, problems


def check_layers(root):
    pkgs = load_workspace_metadata(root)
    graph_all = build_dep_graph(pkgs, include_optional=True)
    heights_all, problems = compute_heights(graph_all)

    graph_req = build_dep_graph(pkgs, include_optional=False)
    heights_req, req_problems = compute_heights(graph_req)
    problems.extend(req_problems)

    contrib_path = os.path.join(root, "CONTRIBUTING.md")
    with open(contrib_path, encoding="utf-8") as fh:
        contrib_text = fh.read()
    declared, parse_problems = parse_contributing_layers(contrib_text)
    problems.extend(parse_problems)

    if heights_all:
        problems.extend(compare_declared_layers(heights_all, declared))

        client = "zero-rs-client"
        if client in heights_req and heights_req[client] != 3:
            problems.append(
                f"{client} normal-only layer is {heights_req[client]}, expected 3"
            )
        if client in heights_all and heights_all[client] != 6:
            problems.append(
                f"{client} layer with optional deps is {heights_all[client]}, expected 6"
            )

    return heights_all, heights_req, problems


def compare_declared_layers(heights, declared):
    problems = []
    ws_names = set(heights.keys())
    decl_names = set(declared.keys())
    for missing in sorted(ws_names - decl_names):
        problems.append(
            f"CONTRIBUTING.md Rule 3 omits workspace crate {missing} (computed layer {heights[missing]})"
        )
    for extra in sorted(decl_names - ws_names):
        problems.append(
            f"CONTRIBUTING.md Rule 3 lists unknown crate {extra} (layer {declared[extra]})"
        )
    for name in sorted(ws_names & decl_names):
        if declared[name] != heights[name]:
            problems.append(
                f"CONTRIBUTING.md Rule 3 places {name} in layer {declared[name]}, "
                f"computed layer is {heights[name]}"
            )
    return problems


def _is_ident_start(ch):
    return ch.isalpha() or ch == "_"


def _is_ident_cont(ch):
    return ch.isalnum() or ch == "_"


def _parse_cfg_is_test(attr_body):
    """Returns True if an attribute body (inside #[...]) is cfg(test) or cfg(all(..., test, ...))."""
    s = attr_body.strip()
    m = re.match(r"^cfg\s*\((.*)\)\s*$", s, re.S)
    if not m:
        return False
    inner = m.group(1).strip()
    if re.fullmatch(r"test", inner):
        return True
    m_all = re.match(r"^all\s*\((.*)\)\s*$", inner, re.S)
    if not m_all:
        return False
    # Split top-level comma-separated predicates inside cfg(all(...)).
    parts = []
    depth = 0
    start = 0
    args = m_all.group(1)
    for idx, ch in enumerate(args):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(args[start:idx].strip())
            start = idx + 1
    parts.append(args[start:].strip())
    return "test" in parts


def _match_raw_string_prefix(src, i):
    """If src[i:] starts a Rust raw string (r#"... or br#"... or cr#"...), return (quote_pos, hashes)."""
    j = i
    if src[j:j + 2] in ("br", "cr") and (j == 0 or not _is_ident_cont(src[j - 1])):
        j += 2
    elif src[j] == "r" and (j == 0 or not _is_ident_cont(src[j - 1])):
        j += 1
    else:
        return None
    hashes = 0
    while j < len(src) and src[j] == "#":
        hashes += 1
        j += 1
    if j < len(src) and src[j] == '"':
        return j, hashes
    return None


def _blank(out, text):
    for ch in text:
        out.append("\n" if ch == "\n" else " ")


def _find_matching_bracket(src, open_pos):
    """Finds the matching ']' for '[' at open_pos, skipping comments and strings."""
    n = len(src)
    i = open_pos + 1
    depth = 1
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            end = _skip_block_comment(src, i)
            i = end
            continue
        rs = _match_raw_string_prefix(src, i)
        if rs is not None:
            i = _skip_raw_string(src, rs[0], rs[1])
            continue
        if ch == '"':
            i = _skip_string(src, i)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _skip_block_comment(src, start):
    n = len(src)
    i = start + 2
    depth = 1
    while i < n and depth > 0:
        if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
            depth += 1
            i += 2
        elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
            depth -= 1
            i += 2
        else:
            i += 1
    return i


def _skip_string(src, quote_pos):
    n = len(src)
    i = quote_pos + 1
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
        elif ch == '"':
            return i + 1
        else:
            i += 1
    return n


def _skip_raw_string(src, quote_pos, hashes):
    end_marker = '"' + ("#" * hashes)
    idx = src.find(end_marker, quote_pos + 1)
    if idx == -1:
        return len(src)
    return idx + len(end_marker)


def _skip_char_literal(src, quote_pos):
    """If src[quote_pos:] is a char literal (not a lifetime), return end index; else None."""
    n = len(src)
    i = quote_pos + 1
    if i >= n:
        return None
    if src[i] == "\\":
        i += 2
        while i < n and src[i] not in ("'", "\n"):
            if i - quote_pos > 12:
                return None
            i += 1
        if i < n and src[i] == "'":
            return i + 1
        return None
    if i + 1 < n and src[i + 1] == "'":
        return i + 2
    return None


def strip_comments_strings_and_cfg_test(src):
    """Strips comments, string/char literals, and #[cfg(test)] items while preserving newlines."""
    n = len(src)
    out = []
    i = 0
    pending_cfg_test = False
    skipping_item = False
    skip_brace_depth = 0
    entered_item_brace = False

    while i < n:
        ch = src[i]

        # Line comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i)
            end = n if nl == -1 else nl
            _blank(out, src[i:end])
            i = end
            continue

        # Nested block comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            end = _skip_block_comment(src, i)
            _blank(out, src[i:end])
            i = end
            continue

        # Raw string.
        rs = _match_raw_string_prefix(src, i)
        if rs is not None:
            end = _skip_raw_string(src, rs[0], rs[1])
            _blank(out, src[i:end])
            i = end
            continue

        # Normal/byte/C string.
        if ch == '"':
            end = _skip_string(src, i)
            _blank(out, src[i:end])
            i = end
            continue
        if (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == '"'
            and (i == 0 or not _is_ident_cont(src[i - 1]))
        ):
            end = _skip_string(src, i + 1)
            _blank(out, src[i:end])
            i = end
            continue

        # Char/byte literal (skip lifetimes).
        if ch == "'":
            end = _skip_char_literal(src, i)
            if end is not None:
                _blank(out, src[i:end])
                i = end
                continue
        if (
            ch == "b"
            and i + 1 < n
            and src[i + 1] == "'"
            and (i == 0 or not _is_ident_cont(src[i - 1]))
        ):
            end = _skip_char_literal(src, i + 1)
            if end is not None:
                _blank(out, src[i:end])
                i = end
                continue

        # Attributes: #[...] and #![...].
        if ch == "#" and not skipping_item:
            j = i + 1
            is_inner = False
            if j < n and src[j] == "!":
                is_inner = True
                j += 1
            while j < n and src[j] in " \t\r\n":
                j += 1
            if j < n and src[j] == "[":
                close_pos = _find_matching_bracket(src, j)
                attr_body = src[j + 1:close_pos]
                if _parse_cfg_is_test(attr_body):
                    if is_inner:
                        _blank(out, src[i:])
                        return "".join(out)
                    pending_cfg_test = True
                _blank(out, src[i:close_pos + 1])
                i = close_pos + 1
                continue

        if skipping_item:
            if ch == "{":
                skip_brace_depth += 1
                entered_item_brace = True
            elif ch == "}":
                if entered_item_brace:
                    skip_brace_depth -= 1
                    if skip_brace_depth == 0:
                        skipping_item = False
                        entered_item_brace = False
            elif ch == ";" and not entered_item_brace:
                skipping_item = False
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if pending_cfg_test:
            if ch in " \t\r\n":
                out.append("\n" if ch == "\n" else " ")
                i += 1
                continue
            pending_cfg_test = False
            skipping_item = True
            skip_brace_depth = 0
            entered_item_brace = False
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _check_std_net_line(rel_path, line):
    """Returns True if every std::net occurrence on `line` is an allowed pure address type."""
    if rel_path not in NET_ADDR_ALLOWLIST:
        return False
    for m in re.finditer(r"\bstd\s*::\s*net\s*::\s*(\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))", line):
        if m.group(2) is not None:
            items = [item.strip() for item in m.group(2).split(",") if item.strip()]
            if not items:
                return False
            for item in items:
                base = item.split(" as ", 1)[0].strip()
                if base not in NET_ADDR_TYPES:
                    return False
        else:
            if m.group(3) not in NET_ADDR_TYPES:
                return False
    # Reject bare `std::net` (e.g., `use std::net;`) without `::`.
    cleaned = re.sub(
        r"\bstd\s*::\s*net\s*::\s*(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)",
        "",
        line,
    )
    if re.search(r"\bstd\s*::\s*net\b", cleaned):
        return False
    return True


def _check_std_thread_line(rel_path, line):
    """Returns True if every std::thread occurrence on `line` is an allowed park_timeout call."""
    if rel_path not in THREAD_PARK_ALLOWLIST:
        return False
    cleaned = re.sub(r"\bstd\s*::\s*thread\s*::\s*park_timeout\b", "", line)
    return not re.search(r"\bstd\s*::\s*thread\b", cleaned)


def scan_rule_1_source(rel_path, src):
    """Scans one Rust source file's text for Rule-1 violations outside #[cfg(test)]."""
    stripped = strip_comments_strings_and_cfg_test(src)
    violations = []
    for lineno, line in enumerate(stripped.splitlines(), 1):
        if re.search(r"\bstd\s*::\s*fs\b", line):
            violations.append(f"{rel_path}:{lineno}: forbidden std::fs outside #[cfg(test)]")
        if re.search(r"\bstd\s*::\s*net\b", line):
            if not _check_std_net_line(rel_path, line):
                violations.append(f"{rel_path}:{lineno}: forbidden std::net outside #[cfg(test)]")
        if re.search(r"\bstd\s*::\s*thread\b", line):
            if not _check_std_thread_line(rel_path, line):
                violations.append(
                    f"{rel_path}:{lineno}: forbidden std::thread outside #[cfg(test)]"
                )
        for m in re.finditer(r"\bstd\s*::\s*\{([^}]*)\}", line):
            items = [item.strip().split("::", 1)[0].split(" as ", 1)[0].strip() for item in m.group(1).split(",")]
            for forbidden in ("fs", "net", "thread"):
                if forbidden in items:
                    violations.append(
                        f"{rel_path}:{lineno}: forbidden std::{forbidden} import outside #[cfg(test)]"
                    )
        if re.search(r"\bstd\s*::\s*time\s*::\s*(Instant|SystemTime)\b", line):
            violations.append(
                f"{rel_path}:{lineno}: forbidden std::time::Instant/SystemTime outside #[cfg(test)]"
            )
        if re.search(r"\b(SystemRandom|OsEntropy)\b", line):
            if rel_path not in RNG_ALLOWLIST:
                violations.append(
                    f"{rel_path}:{lineno}: forbidden SystemRandom/OsEntropy outside #[cfg(test)]"
                )
    return violations


def check_rule_1(root):
    scan_dirs = list(RULE_1_DIRS)
    for proto_src in sorted(glob.glob(os.path.join(root, "protocols", "*", "src"))):
        if os.path.isdir(proto_src):
            scan_dirs.append(os.path.relpath(proto_src, root).replace(os.sep, "/"))

    violations = []
    scanned_files = 0
    for rel_dir in scan_dirs:
        abs_dir = os.path.join(root, rel_dir)
        if not os.path.isdir(abs_dir):
            continue
        for dirpath, _dirnames, filenames in os.walk(abs_dir):
            for fname in sorted(filenames):
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(fpath, root).replace(os.sep, "/")
                with open(fpath, encoding="utf-8") as fh:
                    src = fh.read()
                scanned_files += 1
                violations.extend(scan_rule_1_source(rel_path, src))
    return scanned_files, violations


def run_self_test():
    # 1. Cycle detection.
    heights, probs = compute_heights({"a": ["b"], "b": ["a"]})
    assert not heights and any("cycle" in p for p in probs), f"expected cycle, got {probs}"

    # 2. Valid DAG heights.
    heights, probs = compute_heights({"a": [], "b": ["a"], "c": ["b", "a"]})
    assert not probs and heights == {"a": 0, "b": 1, "c": 2}, (heights, probs)

    # 3. CONTRIBUTING.md Rule 3 parsing and mismatch detection.
    sample_doc = """
3. **Dependencies point down.**
   - Layer 0: `core`, `base`;
   - Layer 1: `io`;
   - Layer 1: `base`.
4. **Durability**
"""
    declared, p = parse_contributing_layers(sample_doc)
    assert any("duplicated" in msg for msg in p), f"expected duplicate error, got {p}"
    cmp_probs = compare_declared_layers(
        {"zero-rs-core": 0, "zero-rs-base": 0, "zero-rs-io": 1, "zero-rs-wal": 2},
        {"zero-rs-core": 0, "zero-rs-base": 1, "zero-rs-io": 1, "zero-rs-ghost": 0},
    )
    assert any("omits workspace crate zero-rs-wal" in msg for msg in cmp_probs), cmp_probs
    assert any("unknown crate zero-rs-ghost" in msg for msg in cmp_probs), cmp_probs
    assert any("zero-rs-base in layer 1" in msg for msg in cmp_probs), cmp_probs

    # 4. #[cfg(test)] skipping must resume after the block and ignore comments/strings.
    rust_sample = r'''
/// Mentions OsEntropy and std::fs in docs.
/* Nested /* std::fs */ comment with SystemRandom */
pub fn ok() {
    let s = "std::fs::read_to_string";
    let r = r#"std::net::TcpStream"#;
    let _ = (s, r);
}
#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;
    fn helper() {
        let _ = std::thread::spawn(|| { let _ = fs::read("x"); let _ = Instant::now(); });
    }
}
#[cfg(test)]
mod external_tests;
pub fn bad_after_tests() {
    let _ = std::fs::metadata("x");
}
#[cfg(not(test))]
pub fn bad_not_test() {
    let _ = std::time::SystemTime::now();
}
'''
    v = scan_rule_1_source("crates/engine/src/sample.rs", rust_sample)
    assert len(v) == 2, f"expected 2 violations after #[cfg(test)], got {v}"
    assert "std::fs" in v[0] and "SystemTime" in v[1], v

    # 5. Inner #![cfg(test)] skips whole file.
    inner_test = "#![cfg(test)]\nuse std::fs;\n"
    assert not scan_rule_1_source("crates/core/src/t.rs", inner_test)

    # 6. Exact Rule-1 allowlists.
    assert not scan_rule_1_source("crates/wire/src/crypto.rs", "let _ = SystemRandom::new();")
    assert not scan_rule_1_source("crates/engine/src/table.rs", "let _ = OsEntropy;")
    assert scan_rule_1_source("crates/engine/src/other.rs", "let _ = OsEntropy;")
    assert scan_rule_1_source("crates/core/src/other.rs", "let _ = SystemRandom::new();")
    assert not scan_rule_1_source("crates/gateway/src/conn.rs", "use std::net::{IpAddr, SocketAddr};")
    assert scan_rule_1_source("crates/gateway/src/conn.rs", "use std::net::{IpAddr, TcpStream};")
    assert scan_rule_1_source("crates/engine/src/other.rs", "use std::net::IpAddr;")
    assert not scan_rule_1_source("crates/core/src/log.rs", "std::thread::park_timeout(timeout);")
    assert scan_rule_1_source("crates/core/src/log.rs", "std::thread::spawn(|| {});")
    assert scan_rule_1_source("crates/engine/src/other.rs", "std::thread::park_timeout(timeout);")
    assert scan_rule_1_source("crates/engine/src/other.rs", "use std::{fs, io};")
    assert scan_rule_1_source("crates/engine/src/other.rs", "let _ = std::time::Instant::now();")

    # 7. Lifetime token must not be misread as a char literal swallowing following code.
    lifetime_sample = "pub fn f<'a>(x: &'a str) -> &'a str { let _ = std::fs::read(x); x }\n"
    lv = scan_rule_1_source("crates/core/src/life.rs", lifetime_sample)
    assert len(lv) == 1 and "std::fs" in lv[0], lv

    print("layer-check: self-test ok")


def main():
    parser = argparse.ArgumentParser(description="Verify workspace layer topology and Rule-1 hygiene.")
    parser.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    root = os.path.abspath(args.root)
    heights_all, heights_req, problems = check_layers(root)
    scanned_files, r1_problems = check_rule_1(root)
    problems.extend(r1_problems)

    by_layer = {}
    for name, layer in sorted(heights_all.items()):
        by_layer.setdefault(layer, []).append(name)
    for layer in sorted(by_layer):
        print(f"layer {layer}: {', '.join(sorted(by_layer[layer]))}")
    if "zero-rs-client" in heights_req and "zero-rs-client" in heights_all:
        print(
            f"zero-rs-client: normal-only layer {heights_req['zero-rs-client']}, "
            f"with optional dir/archive layer {heights_all['zero-rs-client']}"
        )
    print(f"layer-check: {len(heights_all)} workspace crates, {scanned_files} Rule-1 source files scanned")

    if problems:
        for p in problems:
            print(f"layer-check: ERROR: {p}", file=sys.stderr)
        return 1
    print("layer-check: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
