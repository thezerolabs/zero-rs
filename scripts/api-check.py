#!/usr/bin/env python3
"""Public API audit and release-compatibility checker for the zero-rs workspace.

Pure Python 3 standard-library tool (no external packages, no cargo build step):
  1. Parses every published workspace crate's module tree, transitive `pub use`
     re-exports, inherent `impl` methods and `pub const` items from `src/lib.rs`,
     excluding `#[cfg(test)]` items and `pub(crate)`/`pub(super)` items, and
     propagating `#[doc(hidden)]` and `#[cfg(...)]`.
  2. Verifies `docs/API.md` lists every published crate and every externally
     visible public item, verifies summary counts, records an explicit stability
     decision (`non_exhaustive`, `private-constructor`, or `frozen`) for every
     public `enum` and every public `struct` with public fields, and confirms
     source attributes and field visibility match each recorded decision.
  3. Compares the public API against the checked-in baseline JSON
     (`docs/api-baseline-v0.4.0.json`), and whenever `.git` and `--base-ref`
     are available locally also verifies the checked-in baseline matches the
     git tag without drift. Fails on any breaking change not listed in
     `CHANGELOG.md`.

Usage:
  scripts/api-check.py --check [--base-ref v0.4.0] [--baseline docs/api-baseline-v0.4.0.json]
  scripts/api-check.py --check --baseline-only
  scripts/api-check.py --write-baseline docs/api-baseline-v0.4.0.json [--base-ref v0.4.0]
  scripts/api-check.py --self-test
  scripts/api-check.py --dump-breaks [--base-ref v0.4.0]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:
    tomllib = None  # type: ignore[assignment]


VALID_DECISIONS = {"non_exhaustive", "private-constructor", "frozen"}
NON_FIELD_STRUCT_DECISIONS = {"opaque", "unit", "non_exhaustive"}
DEFAULT_BASELINE_REL = "docs/api-baseline-v0.4.0.json"


# ---------------------------------------------------------------------------
# Minimal Cargo.toml loader (uses tomllib on Python 3.11+, stdlib fallback <3.11)
# ---------------------------------------------------------------------------


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    # Minimal fallback covering `[workspace] members` and `[package] name/publish`
    result: Dict[str, Any] = {}
    section: Optional[str] = None
    in_members = False
    members: List[str] = []
    for raw in text.splitlines():
        line = re.sub(r"#.*$", "", raw).strip()
        if not line:
            continue
        if in_members:
            members.extend(re.findall(r'"([^"]+)"', line))
            if "]" in line:
                in_members = False
                result.setdefault("workspace", {})["members"] = members
            continue
        m_sec = re.match(r"^\[+([^\]]+)\]+$", line)
        if m_sec:
            section = m_sec.group(1).strip()
            continue
        if section == "workspace" and line.startswith("members"):
            members = re.findall(r'"([^"]+)"', line)
            if "]" in line:
                result.setdefault("workspace", {})["members"] = members
            else:
                in_members = True
        elif section == "package":
            m_name = re.match(r'^name\s*=\s*"([^"]+)"', line)
            if m_name:
                result.setdefault("package", {})["name"] = m_name.group(1)
            m_pub = re.match(r"^publish\s*=\s*(true|false)\b", line)
            if m_pub:
                result.setdefault("package", {})["publish"] = m_pub.group(1) == "true"
    return result


def parse_toml(text: str) -> Dict[str, Any]:
    if tomllib is not None:
        return tomllib.loads(text)
    return _parse_toml_fallback(text)


# ---------------------------------------------------------------------------
# Rust lexer & lightweight declaration parser
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Tok:
    kind: str  # IDENT, PUNCT, STR, NUM, LIFETIME
    val: str


_FAST_TOK_RE = re.compile(
    r"""
      [ \t\r\n]+
    | //[^\n]*
    | /\*
    | [bc]?r(?P<hashes>\#*)"
    | [bc]?"(?:\\[\s\S]|[^"\\])*"
    | b'(?:\\[\s\S]|[^'\\])*'
    | '(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\\n])'
    | '[A-Za-z_][A-Za-z0-9_]*
    | r\#[A-Za-z_][A-Za-z0-9_]*
    | [A-Za-z_][A-Za-z0-9_]*
    | [0-9][0-9A-Za-z_]*
    | ::|->|=>|\.\.|<=|>=|==|!=|&&|\|\||<<|>>
    | [\s\S]
    """,
    re.VERBOSE,
)


def tokenize(src: str) -> List[Tok]:
    toks: List[Tok] = []
    n = len(src)
    pos = 0
    match = _FAST_TOK_RE.match
    while pos < n:
        m = match(src, pos)
        if m is None:
            pos += 1
            continue
        val = m.group(0)
        end = m.end()
        c0 = val[0]
        if c0 in " \t\r\n" or val.startswith("//"):
            pos = end
            continue
        if val == "/*":
            depth = 1
            i = end
            while i < n and depth > 0:
                nx_open = src.find("/*", i)
                nx_close = src.find("*/", i)
                if nx_close == -1:
                    i = n
                    break
                if nx_open != -1 and nx_open < nx_close:
                    depth += 1
                    i = nx_open + 2
                else:
                    depth -= 1
                    i = nx_close + 2
            pos = i
            continue
        hashes = m.group("hashes")
        if hashes is not None:
            end_pat = '"' + hashes
            e = src.find(end_pat, end)
            j = n if e == -1 else e + len(end_pat)
            toks.append(Tok("STR", src[pos:j]))
            pos = j
            continue
        if c0 == '"' or (c0 in "bc" and len(val) > 1 and val[1] in ('"', "'")):
            toks.append(Tok("STR", val))
        elif c0 == "'":
            if len(val) >= 3 and val[-1] == "'":
                toks.append(Tok("STR", val))
            else:
                toks.append(Tok("LIFETIME", val))
        elif c0.isalpha() or c0 == "_":
            toks.append(Tok("IDENT", val))
        elif c0.isdigit():
            toks.append(Tok("NUM", val))
        else:
            toks.append(Tok("PUNCT", val))
        pos = end
    return toks


def find_matching(toks: List[Tok], i: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    n = len(toks)
    while i < n:
        v = toks[i].val
        if v == open_ch:
            depth += 1
        elif v == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def skip_generics(toks: List[Tok], i: int) -> int:
    if i < len(toks) and toks[i].val == "<":
        depth = 0
        while i < len(toks):
            v = toks[i].val
            if v == "<":
                depth += 1
            elif v == ">":
                depth -= 1
                if depth == 0:
                    return i + 1
            elif v == ">>":
                depth -= 2
                if depth <= 0:
                    return i + 1
            i += 1
    return i


def toks_to_str(toks: List[Tok]) -> str:
    out: List[str] = []
    for t in toks:
        if out and out[-1][-1].isalnum() and t.val[0].isalnum():
            out.append(" ")
        elif out and out[-1] in (",", ":", ";") and t.val not in (")", "]", "}", ">"):
            out.append(" ")
        elif out and t.val in ("->", "=>", "=", "+", "where"):
            out.append(" ")
        elif out and out[-1] in (
            "->",
            "=>",
            "=",
            "+",
            "where",
            "fn",
            "const",
            "type",
            "mut",
            "ref",
            "dyn",
            "impl",
            "unsafe",
            "async",
            "for",
        ):
            out.append(" ")
        out.append(t.val)
    return "".join(out).strip()


def normalize_type_str(s: str) -> str:
    s = " ".join(s.split())
    s = s.replace(", )", ")").replace(", >", ">").replace(" ,", ",")
    s = re.sub(r"\bcrate::(?:[a-zA-Z_][a-zA-Z0-9_]*::)+", "", s)
    s = re.sub(r"\b(?:self|super)::(?:super::)*", "", s)
    return s


def combine_cfgs(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if not a:
        return b
    if not b:
        return a
    if a == b:
        return a
    parts = sorted(set(a.split("; ") + b.split("; ")))
    return "; ".join(parts)


def split_top_level(toks: List[Tok], sep: str = ",") -> List[List[Tok]]:
    parts: List[List[Tok]] = []
    cur: List[Tok] = []
    dp = db = dc = da = 0
    for t in toks:
        v = t.val
        if v == sep and dp == 0 and db == 0 and dc == 0 and da == 0:
            if cur:
                parts.append(cur)
                cur = []
            continue
        if v == "(":
            dp += 1
        elif v == ")":
            dp = max(0, dp - 1)
        elif v == "[":
            db += 1
        elif v == "]":
            db = max(0, db - 1)
        elif v == "{":
            dc += 1
        elif v == "}":
            dc = max(0, dc - 1)
        elif v == "<":
            da += 1
        elif v == ">":
            da = max(0, da - 1)
        elif v == ">>":
            da = max(0, da - 2)
        cur.append(t)
    if cur:
        parts.append(cur)
    return parts


def normalize_fn_sig(sig: str) -> str:
    """Normalize a Rust function signature for SemVer comparison."""
    toks = tokenize(sig)
    n = len(toks)
    i = 0
    quals: List[str] = []
    while i < n and toks[i].val in ("const", "async", "unsafe", "extern"):
        quals.append(toks[i].val)
        if toks[i].val == "extern" and i + 1 < n and toks[i + 1].kind == "STR":
            quals.append(toks[i + 1].val)
            i += 2
        else:
            i += 1
    if i >= n or toks[i].val != "fn":
        return normalize_type_str(sig)
    i += 1
    if i >= n:
        return normalize_type_str(sig)
    name = toks[i].val
    i += 1
    gen_start = i
    i = skip_generics(toks, i)
    gen_str = normalize_type_str(toks_to_str(toks[gen_start:i]))
    params_norm: List[str] = []
    if i < n and toks[i].val == "(":
        close = find_matching(toks, i, "(", ")")
        for ptoks in split_top_level(toks[i + 1 : close], ","):
            vals = [t.val for t in ptoks]
            if vals == ["self"] or vals == ["mut", "self"]:
                params_norm.append("self")
                continue
            if vals and vals[-1] == "self" and vals[0] == "&":
                params_norm.append("&mut self" if "mut" in vals else "&self")
                continue
            colon_idx = None
            dp = db = dc = da = 0
            for idx_p, pt in enumerate(ptoks):
                v = pt.val
                if v == ":" and dp == 0 and db == 0 and dc == 0 and da == 0:
                    colon_idx = idx_p
                    break
                if v == "(":
                    dp += 1
                elif v == ")":
                    dp = max(0, dp - 1)
                elif v == "[":
                    db += 1
                elif v == "]":
                    db = max(0, db - 1)
                elif v == "{":
                    dc += 1
                elif v == "}":
                    dc = max(0, dc - 1)
                elif v == "<":
                    da += 1
                elif v == ">":
                    da = max(0, da - 1)
                elif v == ">>":
                    da = max(0, da - 2)
            if colon_idx is not None:
                params_norm.append(normalize_type_str(toks_to_str(ptoks[colon_idx + 1 :])))
            else:
                params_norm.append(normalize_type_str(toks_to_str(ptoks)))
        i = close + 1
    rest = normalize_type_str(toks_to_str(toks[i:]))
    q_prefix = (" ".join(quals) + " ") if quals else ""
    out = f"{q_prefix}fn {name}{gen_str}({', '.join(params_norm)})"
    if rest:
        out += f" {rest}"
    return out


# ---------------------------------------------------------------------------
# AST & workspace records
# ---------------------------------------------------------------------------


@dataclass
class StructField:
    name: str
    ty: str
    is_pub: bool
    doc_hidden: bool = False
    cfg: Optional[str] = None


@dataclass
class EnumVariant:
    name: str
    shape: str
    non_exhaustive: bool = False
    cfg: Optional[str] = None


@dataclass
class TraitMethod:
    name: str
    sig: str
    required: bool


@dataclass
class ImplMember:
    name: str
    norm_sig: str
    raw_sig: str
    cfg: Optional[str] = None


@dataclass
class TraitImpl:
    trait_leaf: str
    norm_trait: str
    raw_trait: str
    cfg: Optional[str] = None


@dataclass
class Item:
    crate: str
    mod_path: Tuple[str, ...]
    kind: str  # struct, enum, trait, fn, const, type, static
    name: str
    non_exhaustive: bool = False
    doc_hidden: bool = False
    cfg: Optional[str] = None
    derives: List[str] = field(default_factory=list)
    generics: str = ""
    where_clause: str = ""
    supertraits: str = ""
    is_unsafe: bool = False
    struct_kind: str = ""  # named, tuple, unit
    fields: List[StructField] = field(default_factory=list)
    variants: List[EnumVariant] = field(default_factory=list)
    trait_methods: List[TraitMethod] = field(default_factory=list)
    trait_assoc: List[str] = field(default_factory=list)
    sig: str = ""
    file_rel: str = ""

    def has_pub_fields(self) -> bool:
        return self.kind == "struct" and any(f.is_pub for f in self.fields)

    def has_priv_fields(self) -> bool:
        return self.kind == "struct" and any(not f.is_pub for f in self.fields)

    def needs_stability_decision(self) -> bool:
        return self.kind == "enum" or self.has_pub_fields()


@dataclass
class ParsedMod:
    path: Tuple[str, ...]
    file_rel: str
    items: Dict[str, Item] = field(default_factory=dict)
    pub_mods: Dict[str, Tuple[Optional[str], bool]] = field(default_factory=dict)
    priv_mods: Dict[str, Tuple[Optional[str], bool]] = field(default_factory=dict)
    mod_paths: Dict[str, str] = field(default_factory=dict)
    pub_uses: List[Tuple[List[str], Optional[str], Optional[str], bool]] = field(default_factory=list)
    inline_mods: Dict[str, "ParsedMod"] = field(default_factory=dict)
    impl_methods: Dict[str, List[Tuple[str, str, bool, Optional[str]]]] = field(default_factory=dict)
    impl_consts: Dict[str, List[Tuple[str, str, bool, Optional[str]]]] = field(default_factory=dict)
    impl_traits: Dict[str, List[Tuple[str, str, str, bool, Optional[str]]]] = field(default_factory=dict)


@dataclass
class CrateApi:
    crate_dir: str
    name: str
    exported: Dict[Tuple[str, ...], Item]
    all_paths: Dict[Tuple[str, ...], Item]
    # Effective cfg per exported path (None if unconditional on at least one path)
    path_cfgs: Dict[Tuple[str, ...], Optional[str]]
    # External re-exports: exported path -> target path string (e.g. ("ClientError",) -> "zr_wire::ClientError")
    ext_reexports: Dict[Tuple[str, ...], str]
    ext_globs: List[str]
    # Inherent pub methods, pub consts & trait impls keyed by canonical exported path
    methods: Dict[Tuple[str, ...], Dict[str, List[ImplMember]]]
    consts: Dict[Tuple[str, ...], Dict[str, List[ImplMember]]]
    trait_impls: Dict[Tuple[str, ...], List[TraitImpl]] = field(default_factory=dict)


def parse_attrs(toks: List[Tok], i: int) -> Tuple[int, List[str]]:
    attrs: List[str] = []
    n = len(toks)
    while i < n and toks[i].val == "#":
        if i + 1 < n and toks[i + 1].val == "!":
            if i + 2 < n and toks[i + 2].val == "[":
                i = find_matching(toks, i + 2, "[", "]") + 1
                continue
        if i + 1 < n and toks[i + 1].val == "[":
            end = find_matching(toks, i + 1, "[", "]")
            attrs.append(toks_to_str(toks[i + 2 : end]))
            i = end + 1
            continue
        break
    return i, attrs


_INCLUDE_NOT_ALL_TEST = False


def analyze_attrs(
    attrs: List[str],
) -> Tuple[bool, bool, bool, Optional[str], Optional[str], List[str]]:
    is_test = False
    non_ex = False
    doc_hidden = False
    cfgs: List[str] = []
    path_attr: Optional[str] = None
    derives: Set[str] = set()
    for a in attrs:
        compact = a.replace(" ", "")
        if compact == "non_exhaustive":
            non_ex = True
        elif compact == "doc(hidden)" or "doc(hidden" in compact:
            doc_hidden = True
        elif compact.startswith("derive(") and compact.endswith(")"):
            inner_d = compact[7:-1]
            for d_item in inner_d.split(","):
                leaf = d_item.split("::")[-1].strip()
                if leaf:
                    derives.add(leaf)
        elif compact.startswith("cfg(") and compact.endswith(")"):
            inner = compact[4:-1]
            has_test = bool(re.search(r"(?<![A-Za-z0-9_])test(?![A-Za-z0-9_])", inner))
            has_not_test = bool(re.search(r"not\(test\)", inner))
            if inner == "test" or (has_test and not has_not_test and not inner.startswith("any(")):
                if _INCLUDE_NOT_ALL_TEST and inner.startswith("not(all(") and inner.endswith("))"):
                    cfgs.append(a)
                else:
                    is_test = True
            elif inner != "not(test)":
                cfgs.append(a)
        elif compact.startswith("path="):
            m = re.search(r'"([^"]+)"', a)
            if m:
                path_attr = m.group(1)
    return (
        is_test,
        non_ex,
        doc_hidden,
        ("; ".join(cfgs) if cfgs else None),
        path_attr,
        sorted(derives),
    )


def parse_visibility(toks: List[Tok], i: int) -> Tuple[int, str]:
    if i < len(toks) and toks[i].val == "pub":
        if i + 1 < len(toks) and toks[i + 1].val == "(":
            end = find_matching(toks, i + 1, "(", ")")
            return end + 1, "pub_restricted"
        return i + 1, "pub"
    return i, "priv"


def expand_use_tree(
    toks: List[Tok], i: int, end: int, prefix: List[str]
) -> List[Tuple[List[str], Optional[str]]]:
    results: List[Tuple[List[str], Optional[str]]] = []
    cur = list(prefix)
    while i < end:
        if toks[i].val == "::":
            i += 1
            continue
        if toks[i].val == "{":
            close = find_matching(toks, i, "{", "}")
            sub_start = i + 1
            depth = 0
            for j in range(i + 1, close + 1):
                if j == close or (toks[j].val == "," and depth == 0):
                    if sub_start < j:
                        results.extend(expand_use_tree(toks, sub_start, j, cur))
                    sub_start = j + 1
                elif toks[j].val == "{":
                    depth += 1
                elif toks[j].val == "}":
                    depth -= 1
            return results
        if toks[i].val == "*":
            results.append((cur, "*"))
            return results
        if toks[i].val == "as" and i + 1 < end:
            results.append((cur, toks[i + 1].val))
            return results
        if toks[i].kind == "IDENT":
            if toks[i].val == "self" and cur:
                if i + 2 < end and toks[i + 1].val == "as":
                    results.append((cur, toks[i + 2].val))
                else:
                    results.append((cur, None))
                return results
            cur.append(toks[i].val)
            i += 1
            continue
        i += 1
    if cur:
        results.append((cur, None))
    return results


def parse_struct_body(toks: List[Tok], i: int, end: int, is_tuple: bool) -> List[StructField]:
    fields: List[StructField] = []
    idx = 0
    while i < end:
        i, attrs = parse_attrs(toks, i)
        if i >= end:
            break
        is_test, _, doc_hidden, cfg, _, _ = analyze_attrs(attrs)
        i, vis = parse_visibility(toks, i)
        if is_tuple:
            t_start = i
            dp = db = da = dc = 0
            while i < end:
                v = toks[i].val
                if v == "," and dp == 0 and db == 0 and da == 0 and dc == 0:
                    break
                if v == "(":
                    dp += 1
                elif v == ")":
                    dp = max(0, dp - 1)
                elif v == "[":
                    db += 1
                elif v == "]":
                    db = max(0, db - 1)
                elif v == "{":
                    dc += 1
                elif v == "}":
                    dc = max(0, dc - 1)
                elif v == "<":
                    da += 1
                elif v == ">":
                    da = max(0, da - 1)
                elif v == ">>":
                    da = max(0, da - 2)
                i += 1
            if not is_test and t_start < i:
                fields.append(
                    StructField(
                        str(idx),
                        normalize_type_str(toks_to_str(toks[t_start:i])),
                        vis == "pub",
                        doc_hidden,
                        cfg,
                    )
                )
                idx += 1
            if i < end and toks[i].val == ",":
                i += 1
        else:
            if i >= end or toks[i].kind != "IDENT":
                i += 1
                continue
            fname = toks[i].val
            i += 1
            if i < end and toks[i].val == ":":
                i += 1
            t_start = i
            dp = db = da = dc = 0
            while i < end:
                v = toks[i].val
                if v == "," and dp == 0 and db == 0 and da == 0 and dc == 0:
                    break
                if v == "(":
                    dp += 1
                elif v == ")":
                    dp = max(0, dp - 1)
                elif v == "[":
                    db += 1
                elif v == "]":
                    db = max(0, db - 1)
                elif v == "{":
                    dc += 1
                elif v == "}":
                    dc = max(0, dc - 1)
                elif v == "<":
                    da += 1
                elif v == ">":
                    da = max(0, da - 1)
                elif v == ">>":
                    da = max(0, da - 2)
                i += 1
            if not is_test:
                fields.append(
                    StructField(
                        fname,
                        normalize_type_str(toks_to_str(toks[t_start:i])),
                        vis == "pub",
                        doc_hidden,
                        cfg,
                    )
                )
            if i < end and toks[i].val == ",":
                i += 1
    return fields


def parse_enum_variants(toks: List[Tok], i: int, end: int) -> List[EnumVariant]:
    variants: List[EnumVariant] = []
    while i < end:
        i, attrs = parse_attrs(toks, i)
        if i >= end:
            break
        is_test, non_ex, _, cfg, _, _ = analyze_attrs(attrs)
        if i >= end or toks[i].kind != "IDENT":
            i += 1
            continue
        vname = toks[i].val
        i += 1
        shape = "unit"
        if i < end and toks[i].val == "(":
            close = find_matching(toks, i, "(", ")")
            shape = f"tuple({normalize_type_str(toks_to_str(toks[i + 1 : close]))})"
            i = close + 1
        elif i < end and toks[i].val == "{":
            close = find_matching(toks, i, "{", "}")
            flds = parse_struct_body(toks, i + 1, close, is_tuple=False)
            shape = "struct{" + ", ".join(f"{f.name}: {f.ty}" for f in flds) + "}"
            i = close + 1
        while i < end and toks[i].val != ",":
            if toks[i].val == "(":
                i = find_matching(toks, i, "(", ")") + 1
            elif toks[i].val == "{":
                i = find_matching(toks, i, "{", "}") + 1
            else:
                i += 1
        if i < end and toks[i].val == ",":
            i += 1
        if not is_test:
            variants.append(EnumVariant(vname, shape, non_ex, cfg))
    return variants


def is_fn_start(toks: List[Tok], i: int, end: int) -> bool:
    j = i
    while j < end and toks[j].val in ("const", "async", "unsafe", "extern"):
        if toks[j].val == "extern" and j + 1 < end and toks[j + 1].kind == "STR":
            j += 2
        else:
            j += 1
    return j < end and toks[j].val == "fn"


def parse_fn_sig(toks: List[Tok], i: int, end: int) -> Tuple[int, str, str, bool]:
    sig_start = i
    while i < end and toks[i].val in ("const", "async", "unsafe", "extern"):
        if toks[i].val == "extern" and i + 1 < end and toks[i + 1].kind == "STR":
            i += 2
        else:
            i += 1
    if i >= end or toks[i].val != "fn":
        return i, "", "", False
    i += 1
    if i >= end or toks[i].kind != "IDENT":
        return i, "", "", False
    name = toks[i].val
    i += 1
    i = skip_generics(toks, i)
    if i < end and toks[i].val == "(":
        i = find_matching(toks, i, "(", ")") + 1
    while i < end and toks[i].val not in ("{", ";"):
        if toks[i].val == "(":
            i = find_matching(toks, i, "(", ")") + 1
        elif toks[i].val == "[":
            i = find_matching(toks, i, "[", "]") + 1
        else:
            i += 1
    sig = toks_to_str(toks[sig_start:i])
    has_body = False
    if i < end and toks[i].val == "{":
        has_body = True
        i = find_matching(toks, i, "{", "}") + 1
    elif i < end and toks[i].val == ";":
        i += 1
    return i, name, sig, has_body


def parse_trait_body(toks: List[Tok], i: int, end: int) -> Tuple[List[TraitMethod], List[str]]:
    methods: List[TraitMethod] = []
    assocs: List[str] = []
    while i < end:
        i, attrs = parse_attrs(toks, i)
        if i >= end:
            break
        is_test, _, _, _, _, _ = analyze_attrs(attrs)
        if i >= end:
            break
        if is_fn_start(toks, i, end):
            ni, name, sig, has_body = parse_fn_sig(toks, i, end)
            if not is_test and name:
                methods.append(TraitMethod(name, sig, required=not has_body))
            i = ni
            continue
        if toks[i].val in ("type", "const"):
            start = i
            while i < end and toks[i].val != ";":
                if toks[i].val == "{":
                    i = find_matching(toks, i, "{", "}") + 1
                else:
                    i += 1
            if not is_test:
                assocs.append(normalize_type_str(toks_to_str(toks[start:i])))
            if i < end and toks[i].val == ";":
                i += 1
            continue
        i += 1
    return methods, assocs


def _extract_impl_type_params(gen_toks: List[Tok]) -> Set[str]:
    if not gen_toks or gen_toks[0].val != "<":
        return set()
    inner = gen_toks[1:-1] if gen_toks[-1].val == ">" else gen_toks[1:]
    names: Set[str] = set()
    for part in split_top_level(inner, ","):
        if not part:
            continue
        if part[0].kind == "LIFETIME" or part[0].val == "const":
            continue
        if part[0].kind == "IDENT":
            names.add(part[0].val)
    return names


def _parse_trait_impl_header(
    hdr_toks: List[Tok], impl_type_params: Set[str], is_unsafe_impl: bool
) -> Optional[Tuple[str, str, str, str]]:
    """Parse `<Trait> for <Target> [where ...]` into `(target_name, trait_leaf, norm_trait, raw_trait)`."""
    depth = 0
    for_idx: Optional[int] = None
    where_idx: int = len(hdr_toks)
    for idx_h, ht in enumerate(hdr_toks):
        if ht.val in ("<", "(", "["):
            depth += 1
        elif ht.val in (">", ")", "]"):
            depth = max(0, depth - 1)
        elif ht.val == ">>":
            depth = max(0, depth - 2)
        elif depth == 0 and ht.val == "where":
            where_idx = idx_h
            break
        elif (
            depth == 0
            and for_idx is None
            and ht.val == "for"
            and (idx_h + 1 >= len(hdr_toks) or hdr_toks[idx_h + 1].val != "<")
        ):
            for_idx = idx_h
    if for_idx is None:
        return None
    trait_toks = hdr_toks[:for_idx]
    target_toks = hdr_toks[for_idx + 1 : where_idx]
    if not trait_toks or not target_toks:
        return None
    # Skip negative trait impls (`impl !Send for ...`)
    if any(t.val == "!" for t in trait_toks[:2]):
        return None

    # Parse target receiver prefix (`&`, `&mut`) and principal type identifier
    ti = 0
    ref_prefix = ""
    while ti < len(target_toks):
        tv = target_toks[ti].val
        if tv == "&":
            ti += 1
            if ti < len(target_toks) and target_toks[ti].kind == "LIFETIME":
                ti += 1
            if ti < len(target_toks) and target_toks[ti].val == "mut":
                ref_prefix += "&mut "
                ti += 1
            else:
                ref_prefix += "&"
        else:
            break
    if ti >= len(target_toks) or target_toks[ti].kind != "IDENT" or target_toks[ti].val == "dyn":
        return None
    # Walk leading path segments `mod_a::mod_b::TypeName` before `<`
    path_idents: List[str] = []
    while ti < len(target_toks) and target_toks[ti].kind == "IDENT":
        path_idents.append(target_toks[ti].val)
        if ti + 1 < len(target_toks) and target_toks[ti + 1].val == "::":
            ti += 2
        else:
            ti += 1
            break
    if not path_idents:
        return None
    target_name = path_idents[-1]
    # Skip blanket impls `impl<F> Trait for F`
    if len(path_idents) == 1 and ti >= len(target_toks) and target_name in impl_type_params:
        return None

    # Normalize trait path to `<TraitLeaf>[<NormalizedArgs>]`
    tr_i = 0
    trait_idents: List[str] = []
    while tr_i < len(trait_toks) and trait_toks[tr_i].kind == "IDENT":
        trait_idents.append(trait_toks[tr_i].val)
        if tr_i + 1 < len(trait_toks) and trait_toks[tr_i + 1].val == "::":
            tr_i += 2
        else:
            tr_i += 1
            break
    if not trait_idents:
        return None
    trait_leaf = trait_idents[-1]
    trait_rest = normalize_type_str(toks_to_str(trait_toks[tr_i:]))
    unsafe_prefix = "unsafe " if is_unsafe_impl else ""
    norm_trait = f"{unsafe_prefix}{ref_prefix}{trait_leaf}{trait_rest}".strip()
    raw_trait = f"{unsafe_prefix}{toks_to_str(trait_toks)}".strip()
    if ref_prefix:
        raw_trait = f"{raw_trait} (for {ref_prefix.strip()} Self)"
    return target_name, trait_leaf, norm_trait, raw_trait


def parse_module_tokens(
    crate: str, mod_path: Tuple[str, ...], file_rel: str, toks: List[Tok], start: int, end: int
) -> ParsedMod:
    pm = ParsedMod(path=mod_path, file_rel=file_rel)
    i = start
    while i < end:
        i, attrs = parse_attrs(toks, i)
        if i >= end:
            break
        is_test, non_ex, doc_hidden, cfg, path_attr, derives = analyze_attrs(attrs)
        i, vis = parse_visibility(toks, i)
        if i >= end:
            break
        v = toks[i].val

        # Macro invocation or macro_rules!
        if toks[i].kind == "IDENT" and i + 1 < end and toks[i + 1].val == "!":
            i += 2
            if i < end and toks[i].kind == "IDENT":
                i += 1
            if i < end and toks[i].val == "{":
                i = find_matching(toks, i, "{", "}") + 1
            elif i < end and toks[i].val == "(":
                i = find_matching(toks, i, "(", ")") + 1
                if i < end and toks[i].val == ";":
                    i += 1
            elif i < end and toks[i].val == "[":
                i = find_matching(toks, i, "[", "]") + 1
                if i < end and toks[i].val == ";":
                    i += 1
            continue

        if v == "extern" and i + 1 < end and toks[i + 1].val == "crate":
            while i < end and toks[i].val != ";":
                i += 1
            i += 1
            continue

        if v == "mod" and i + 1 < end and toks[i + 1].kind == "IDENT":
            mname = toks[i + 1].val
            i += 2
            if i < end and toks[i].val == ";":
                i += 1
                if not is_test:
                    if path_attr:
                        pm.mod_paths[mname] = path_attr
                    if vis == "pub":
                        pm.pub_mods[mname] = (cfg, doc_hidden)
                    else:
                        pm.priv_mods[mname] = (cfg, doc_hidden)
            elif i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                if not is_test:
                    sub = parse_module_tokens(crate, mod_path + (mname,), file_rel, toks, i + 1, close)
                    pm.inline_mods[mname] = sub
                    if vis == "pub":
                        pm.pub_mods[mname] = (cfg, doc_hidden)
                    else:
                        pm.priv_mods[mname] = (cfg, doc_hidden)
                i = close + 1
            continue

        if v == "use":
            u_start = i + 1
            while i < end and toks[i].val != ";":
                if toks[i].val == "{":
                    i = find_matching(toks, i, "{", "}") + 1
                else:
                    i += 1
            if vis == "pub" and not is_test:
                for segs, alias in expand_use_tree(toks, u_start, i, []):
                    pm.pub_uses.append((segs, alias, cfg, doc_hidden))
            i += 1
            continue

        if v == "struct" and i + 1 < end and toks[i + 1].kind == "IDENT":
            name = toks[i + 1].val
            i += 2
            gen_start = i
            i = skip_generics(toks, i)
            generics = normalize_type_str(toks_to_str(toks[gen_start:i]))
            skind = "unit"
            fields: List[StructField] = []
            where_clause = ""
            if i < end and toks[i].val == "(":
                close = find_matching(toks, i, "(", ")")
                skind = "tuple"
                fields = parse_struct_body(toks, i + 1, close, is_tuple=True)
                i = close + 1
                w_start = i
                while i < end and toks[i].val != ";":
                    i += 1
                where_clause = normalize_type_str(toks_to_str(toks[w_start:i]))
                if i < end and toks[i].val == ";":
                    i += 1
            else:
                w_start = i
                while i < end and toks[i].val not in ("{", ";"):
                    if toks[i].val == "(":
                        i = find_matching(toks, i, "(", ")") + 1
                    elif toks[i].val == "[":
                        i = find_matching(toks, i, "[", "]") + 1
                    else:
                        i += 1
                where_clause = normalize_type_str(toks_to_str(toks[w_start:i]))
                if i < end and toks[i].val == "{":
                    close = find_matching(toks, i, "{", "}")
                    skind = "named"
                    fields = parse_struct_body(toks, i + 1, close, is_tuple=False)
                    i = close + 1
                elif i < end and toks[i].val == ";":
                    i += 1
            if vis == "pub" and not is_test:
                pm.items[name] = Item(
                    crate=crate,
                    mod_path=mod_path,
                    kind="struct",
                    name=name,
                    non_exhaustive=non_ex,
                    doc_hidden=doc_hidden,
                    cfg=cfg,
                    derives=derives,
                    generics=generics,
                    where_clause=where_clause,
                    struct_kind=skind,
                    fields=fields,
                    file_rel=file_rel,
                )
            continue

        if v == "enum" and i + 1 < end and toks[i + 1].kind == "IDENT":
            name = toks[i + 1].val
            i += 2
            gen_start = i
            i = skip_generics(toks, i)
            generics = normalize_type_str(toks_to_str(toks[gen_start:i]))
            w_start = i
            while i < end and toks[i].val != "{":
                if toks[i].val == "(":
                    i = find_matching(toks, i, "(", ")") + 1
                elif toks[i].val == "[":
                    i = find_matching(toks, i, "[", "]") + 1
                else:
                    i += 1
            where_clause = normalize_type_str(toks_to_str(toks[w_start:i]))
            variants: List[EnumVariant] = []
            if i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                variants = parse_enum_variants(toks, i + 1, close)
                i = close + 1
            if vis == "pub" and not is_test:
                pm.items[name] = Item(
                    crate=crate,
                    mod_path=mod_path,
                    kind="enum",
                    name=name,
                    non_exhaustive=non_ex,
                    doc_hidden=doc_hidden,
                    cfg=cfg,
                    derives=derives,
                    generics=generics,
                    where_clause=where_clause,
                    variants=variants,
                    file_rel=file_rel,
                )
            continue

        if v == "trait" or (v == "unsafe" and i + 1 < end and toks[i + 1].val == "trait"):
            is_unsafe_trait = v == "unsafe"
            if is_unsafe_trait:
                i += 1
            name = toks[i + 1].val if i + 1 < end else ""
            i += 2
            gen_start = i
            i = skip_generics(toks, i)
            generics = normalize_type_str(toks_to_str(toks[gen_start:i]))
            hdr_start = i
            while i < end and toks[i].val != "{":
                if toks[i].val == "(":
                    i = find_matching(toks, i, "(", ")") + 1
                elif toks[i].val == "[":
                    i = find_matching(toks, i, "[", "]") + 1
                else:
                    i += 1
            tr_hdr = toks[hdr_start:i]
            tr_depth = 0
            tr_where_idx = len(tr_hdr)
            for idx_t, tt in enumerate(tr_hdr):
                if tt.val in ("<", "(", "["):
                    tr_depth += 1
                elif tt.val in (">", ")", "]"):
                    tr_depth = max(0, tr_depth - 1)
                elif tt.val == ">>":
                    tr_depth = max(0, tr_depth - 2)
                elif tr_depth == 0 and tt.val == "where":
                    tr_where_idx = idx_t
                    break
            sup_toks = tr_hdr[:tr_where_idx]
            if sup_toks and sup_toks[0].val == ":":
                sup_toks = sup_toks[1:]
            supertraits = normalize_type_str(toks_to_str(sup_toks))
            where_clause = normalize_type_str(toks_to_str(tr_hdr[tr_where_idx:]))
            methods: List[TraitMethod] = []
            assocs: List[str] = []
            if i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                methods, assocs = parse_trait_body(toks, i + 1, close)
                i = close + 1
            if vis == "pub" and not is_test and name:
                pm.items[name] = Item(
                    crate=crate,
                    mod_path=mod_path,
                    kind="trait",
                    name=name,
                    non_exhaustive=non_ex,
                    doc_hidden=doc_hidden,
                    cfg=cfg,
                    generics=generics,
                    where_clause=where_clause,
                    supertraits=supertraits,
                    is_unsafe=is_unsafe_trait,
                    trait_methods=methods,
                    trait_assoc=assocs,
                    file_rel=file_rel,
                )
            continue

        if v == "impl" or (v == "unsafe" and i + 1 < end and toks[i + 1].val == "impl"):
            is_unsafe_impl = v == "unsafe"
            if is_unsafe_impl:
                i += 1
            i += 1
            impl_gen_start = i
            i = skip_generics(toks, i)
            impl_type_params = _extract_impl_type_params(toks[impl_gen_start:i])
            hdr_start = i
            while i < end and toks[i].val != "{":
                if toks[i].val == "(":
                    i = find_matching(toks, i, "(", ")") + 1
                else:
                    i += 1
            hdr_toks = toks[hdr_start:i]
            is_trait_impl = False
            depth = 0
            target_name = ""
            for idx_h, ht in enumerate(hdr_toks):
                if ht.val in ("<", "(", "["):
                    depth += 1
                elif ht.val in (">", ")", "]"):
                    depth = max(0, depth - 1)
                elif ht.val == ">>":
                    depth = max(0, depth - 2)
                elif depth == 0 and ht.val == "where":
                    break
                elif (
                    depth == 0
                    and ht.val == "for"
                    and (idx_h + 1 >= len(hdr_toks) or hdr_toks[idx_h + 1].val != "<")
                ):
                    is_trait_impl = True
                    break
                elif depth == 0 and ht.kind == "IDENT":
                    target_name = ht.val
            if is_trait_impl and not is_test:
                parsed_ti = _parse_trait_impl_header(hdr_toks, impl_type_params, is_unsafe_impl)
                if parsed_ti is not None:
                    ti_target, ti_leaf, ti_norm, ti_raw = parsed_ti
                    pm.impl_traits.setdefault(ti_target, []).append(
                        (ti_leaf, ti_norm, ti_raw, doc_hidden, cfg)
                    )
            if i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                if not is_trait_impl and not is_test and target_name:
                    j = i + 1
                    while j < close:
                        j, mattrs = parse_attrs(toks, j)
                        if j >= close:
                            break
                        m_test, _, m_dh, m_cfg, _, _ = analyze_attrs(mattrs)
                        j, mvis = parse_visibility(toks, j)
                        if j >= close:
                            break
                        if is_fn_start(toks, j, close):
                            nj, mname, msig, _ = parse_fn_sig(toks, j, close)
                            if mvis == "pub" and not m_test and mname:
                                pm.impl_methods.setdefault(target_name, []).append(
                                    (mname, msig, m_dh or doc_hidden, combine_cfgs(cfg, m_cfg))
                                )
                            j = nj
                        elif toks[j].val == "const":
                            c_start = j
                            cname = toks[j + 1].val if j + 1 < close and toks[j + 1].kind == "IDENT" else ""
                            while j < close and toks[j].val != ";":
                                if toks[j].val == "{":
                                    j = find_matching(toks, j, "{", "}") + 1
                                elif toks[j].val == "(":
                                    j = find_matching(toks, j, "(", ")") + 1
                                else:
                                    j += 1
                            csig = toks_to_str(toks[c_start:j])
                            if j < close and toks[j].val == ";":
                                j += 1
                            if mvis == "pub" and not m_test and cname and cname != "_":
                                pm.impl_consts.setdefault(target_name, []).append(
                                    (cname, csig, m_dh or doc_hidden, combine_cfgs(cfg, m_cfg))
                                )
                        elif toks[j].val == "type":
                            while j < close and toks[j].val != ";":
                                if toks[j].val == "{":
                                    j = find_matching(toks, j, "{", "}") + 1
                                else:
                                    j += 1
                            j += 1
                        else:
                            j += 1
                i = close + 1
            continue

        if is_fn_start(toks, i, end):
            ni, name, sig, _ = parse_fn_sig(toks, i, end)
            if vis == "pub" and not is_test and name:
                pm.items[name] = Item(
                    crate=crate,
                    mod_path=mod_path,
                    kind="fn",
                    name=name,
                    non_exhaustive=non_ex,
                    doc_hidden=doc_hidden,
                    cfg=cfg,
                    sig=sig,
                    file_rel=file_rel,
                )
            i = ni
            continue

        if v in ("const", "static", "type"):
            kind = v
            start_i = i
            i += 1
            if kind == "static" and i < end and toks[i].val == "mut":
                i += 1
            name = toks[i].val if i < end and toks[i].kind == "IDENT" else ""
            while i < end and toks[i].val != ";":
                if toks[i].val == "{":
                    i = find_matching(toks, i, "{", "}") + 1
                elif toks[i].val == "(":
                    i = find_matching(toks, i, "(", ")") + 1
                else:
                    i += 1
            sig = toks_to_str(toks[start_i:i])
            if i < end and toks[i].val == ";":
                i += 1
            if vis == "pub" and not is_test and name and name != "_":
                pm.items[name] = Item(
                    crate=crate,
                    mod_path=mod_path,
                    kind=kind,
                    name=name,
                    non_exhaustive=non_ex,
                    doc_hidden=doc_hidden,
                    cfg=cfg,
                    sig=sig,
                    file_rel=file_rel,
                )
            continue

        if v == "{":
            i = find_matching(toks, i, "{", "}") + 1
        elif v == "(":
            i = find_matching(toks, i, "(", ")") + 1
        else:
            i += 1
    return pm


# ---------------------------------------------------------------------------
# Source providers (working tree and deadlock-free batched git ref)
# ---------------------------------------------------------------------------


class SourceProvider:
    def read_file(self, rel: str) -> Optional[str]:
        raise NotImplementedError

    def list_crates(self) -> List[Tuple[str, str]]:
        raise NotImplementedError


class WorktreeProvider(SourceProvider):
    def __init__(self, root: str):
        self.root = root

    def read_file(self, rel: str) -> Optional[str]:
        p = os.path.join(self.root, rel)
        if not os.path.isfile(p):
            return None
        with open(p, "r", encoding="utf-8") as f:
            return f.read()

    def list_crates(self) -> List[Tuple[str, str]]:
        with open(os.path.join(self.root, "Cargo.toml"), "r", encoding="utf-8") as f:
            ws = parse_toml(f.read())
        members = ws.get("workspace", {}).get("members", [])
        out: List[Tuple[str, str]] = []
        for m in members:
            for d in sorted(glob.glob(os.path.join(self.root, m))):
                toml_p = os.path.join(d, "Cargo.toml")
                if not os.path.isfile(toml_p):
                    continue
                with open(toml_p, "r", encoding="utf-8") as f:
                    cd = parse_toml(f.read())
                pkg = cd.get("package", {})
                if pkg.get("publish", True) is False:
                    continue
                rel_d = os.path.relpath(d, self.root).replace("\\", "/")
                if os.path.isfile(os.path.join(d, "src", "lib.rs")):
                    out.append((rel_d, pkg["name"]))
        return sorted(out, key=lambda x: x[1])


class GitRefProvider(SourceProvider):
    """Reads files from a git ref via `git cat-file --batch` using communicate()."""

    def __init__(self, root: str, ref: str):
        self.root = root
        self.ref = ref
        raw = subprocess.check_output(
            ["git", "-C", root, "ls-tree", "-r", ref],
            text=True,
            stderr=subprocess.PIPE,
        )
        self.blobs: Dict[str, str] = {}
        for line in raw.splitlines():
            meta, path = line.split("\t", 1)
            parts = meta.split()
            if len(parts) >= 3 and parts[1] == "blob":
                self.blobs[path] = parts[2]
        self._cache: Dict[str, str] = {}
        wanted = [
            p
            for p in self.blobs
            if p == "Cargo.toml" or p.endswith("/Cargo.toml") or p.endswith(".rs")
        ]
        self._batch_load(wanted)

    def _batch_load(self, paths: List[str]) -> None:
        if not paths:
            return
        payload = ("\n".join(self.blobs[p] for p in paths) + "\n").encode("ascii")
        with subprocess.Popen(
            ["git", "-C", self.root, "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            stdout, stderr = proc.communicate(payload)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"git cat-file --batch failed ({proc.returncode}): "
                    f"{stderr.decode('utf-8', errors='replace').strip()}"
                )
        off = 0
        total = len(stdout)
        for path in paths:
            nl = stdout.find(b"\n", off)
            if nl == -1:
                break
            hdr = stdout[off:nl].decode("ascii", errors="replace").strip().split()
            off = nl + 1
            if len(hdr) >= 3 and hdr[1] == "blob":
                size = int(hdr[2])
                data = stdout[off : off + size]
                off += size + 1  # skip trailing newline
                self._cache[path] = data.decode("utf-8", errors="replace")
            if off >= total:
                break

    def read_file(self, rel: str) -> Optional[str]:
        if rel not in self.blobs:
            return None
        if rel not in self._cache:
            self._batch_load([rel])
        return self._cache.get(rel)

    def list_crates(self) -> List[Tuple[str, str]]:
        ws_txt = self.read_file("Cargo.toml")
        if ws_txt is None:
            return []
        ws = parse_toml(ws_txt)
        members = ws.get("workspace", {}).get("members", [])
        out: List[Tuple[str, str]] = []
        for f in sorted(self.blobs):
            if not f.endswith("/Cargo.toml"):
                continue
            d = os.path.dirname(f)
            matched = False
            for m in members:
                if (
                    m.endswith("/*")
                    and os.path.dirname(d) == m[:-2]
                    and "/" not in os.path.relpath(d, m[:-2])
                ):
                    matched = True
                elif d == m:
                    matched = True
            if not matched:
                continue
            cd = parse_toml(self.read_file(f) or "")
            pkg = cd.get("package", {})
            if pkg.get("publish", True) is False:
                continue
            if f"{d}/src/lib.rs" in self.blobs:
                out.append((d, pkg["name"]))
        return sorted(out, key=lambda x: x[1])


# ---------------------------------------------------------------------------
# Transitive module resolution & crate loading
# ---------------------------------------------------------------------------


def load_crate(
    prov: SourceProvider, crate_dir: str, crate_name: str, *, include_hidden: bool = False
) -> CrateApi:
    mods: Dict[Tuple[str, ...], ParsedMod] = {}
    mod_cfgs: Dict[Tuple[str, ...], Optional[str]] = {(): None}

    def load_mod(
        mod_path: Tuple[str, ...],
        file_rel: str,
        parent_cfg: Optional[str],
        inline: Optional[ParsedMod] = None,
    ) -> None:
        if inline is not None:
            pm = inline
        else:
            txt = prov.read_file(file_rel)
            if txt is None:
                return
            toks = tokenize(txt)
            pm = parse_module_tokens(crate_name, mod_path, file_rel, toks, 0, len(toks))
        mods[mod_path] = pm
        mod_cfgs[mod_path] = parent_cfg
        base_dir = os.path.dirname(file_rel)
        is_mod_root = os.path.basename(file_rel) in ("lib.rs", "mod.rs")
        sub_dir = (
            base_dir
            if is_mod_root
            else os.path.join(base_dir, os.path.splitext(os.path.basename(file_rel))[0])
        )
        all_subs: List[Tuple[str, Optional[str]]] = [
            (sm, scfg) for sm, (scfg, _) in pm.pub_mods.items()
        ] + [(sm, scfg) for sm, (scfg, _) in pm.priv_mods.items()]
        for sm, scfg in all_subs:
            sub_path = mod_path + (sm,)
            eff_cfg = combine_cfgs(parent_cfg, scfg)
            if sm in pm.inline_mods:
                load_mod(sub_path, file_rel, eff_cfg, inline=pm.inline_mods[sm])
                continue
            if sm in pm.mod_paths:
                cand = os.path.normpath(os.path.join(base_dir, pm.mod_paths[sm])).replace("\\", "/")
                load_mod(sub_path, cand, eff_cfg)
                continue
            c1 = f"{sub_dir}/{sm}.rs"
            c2 = f"{sub_dir}/{sm}/mod.rs"
            if prov.read_file(c1) is not None:
                load_mod(sub_path, c1, eff_cfg)
            elif prov.read_file(c2) is not None:
                load_mod(sub_path, c2, eff_cfg)

    load_mod((), f"{crate_dir}/src/lib.rs", None)

    # Fixed-point transitive export resolution per module:
    # mod_exports[mpath][name] = (entry_kind, payload, hidden, cfg)
    #   entry_kind == "item": payload is Item
    #   entry_kind == "mod":  payload is Tuple[str, ...] (target mod_path)
    #   entry_kind == "ext":  payload is str (external path string)
    mod_exports: Dict[Tuple[str, ...], Dict[str, Tuple[str, Any, bool, Optional[str]]]] = {}
    mod_ext_globs: Dict[Tuple[str, ...], Set[Tuple[str, bool, Optional[str]]]] = {}

    for mpath, pm in mods.items():
        ex: Dict[str, Tuple[str, Any, bool, Optional[str]]] = {}
        for name, it in pm.items.items():
            ex[name] = ("item", it, it.doc_hidden, combine_cfgs(mod_cfgs.get(mpath), it.cfg))
        for sm, (scfg, sdh) in pm.pub_mods.items():
            target_mp = mpath + (sm,)
            if target_mp in mods:
                ex[sm] = ("mod", target_mp, sdh, combine_cfgs(mod_cfgs.get(mpath), scfg))
        mod_exports[mpath] = ex
        mod_ext_globs[mpath] = set()

    def resolve_local(from_mod: Tuple[str, ...], segs: List[str]) -> Optional[Tuple[str, Any, bool, Optional[str]]]:
        """Resolve `segs` through local modules and already-resolved transitive exports."""
        if not segs:
            return None
        starts: List[Tuple[Tuple[str, ...], List[str]]] = []
        if segs[0] == "crate":
            starts.append(((), segs[1:]))
        elif segs[0] == "self":
            starts.append((from_mod, segs[1:]))
        elif segs[0] == "super":
            up = list(from_mod)
            idx = 0
            while idx < len(segs) and segs[idx] == "super":
                if up:
                    up.pop()
                idx += 1
            starts.append((tuple(up), segs[idx:]))
        else:
            starts.append((from_mod, segs))
            if from_mod != ():
                starts.append(((), segs))

        for start_mod, rest in starts:
            if not rest:
                if start_mod in mods:
                    return ("mod", start_mod, False, mod_cfgs.get(start_mod))
                continue
            cur = start_mod
            ok = True
            acc_hidden = False
            acc_cfg: Optional[str] = None
            for seg in rest[:-1]:
                sub_mp = cur + (seg,)
                if sub_mp in mods:
                    cur = sub_mp
                    continue
                exp_entry = mod_exports.get(cur, {}).get(seg)
                if exp_entry is not None and exp_entry[0] == "mod":
                    cur = exp_entry[1]
                    acc_hidden = acc_hidden or exp_entry[2]
                    acc_cfg = combine_cfgs(acc_cfg, exp_entry[3])
                    continue
                ok = False
                break
            if not ok:
                continue
            last = rest[-1]
            # Prefer resolved export in cur (covers items, pub mods, AND transitive re-exports)
            exp_entry = mod_exports.get(cur, {}).get(last)
            if exp_entry is not None:
                return (
                    exp_entry[0],
                    exp_entry[1],
                    acc_hidden or exp_entry[2],
                    combine_cfgs(acc_cfg, exp_entry[3]),
                )
            # Also allow stepping into a private submodule (`mod inner; pub use inner::Foo;`)
            sub_mp = cur + (last,)
            if sub_mp in mods:
                return ("mod", sub_mp, acc_hidden, combine_cfgs(acc_cfg, mod_cfgs.get(sub_mp)))
            # Direct pub item inside private submodule (already in mod_exports[cur], double-check)
            if cur in mods and last in mods[cur].items:
                it = mods[cur].items[last]
                return ("item", it, acc_hidden or it.doc_hidden, combine_cfgs(acc_cfg, it.cfg))
        return None

    def merge_export(
        ex: Dict[str, Tuple[str, Any, bool, Optional[str]]],
        name: str,
        entry: Tuple[str, Any, bool, Optional[str]],
    ) -> bool:
        prev = ex.get(name)
        if prev is None:
            ex[name] = entry
            return True
        if prev[0] == entry[0] and prev[1] is entry[1]:
            # If any path is non-hidden or unconditional, prefer the more visible form
            new_hidden = prev[2] and entry[2]
            new_cfg = None if (prev[3] is None or entry[3] is None) else prev[3]
            if new_hidden != prev[2] or new_cfg != prev[3]:
                ex[name] = (prev[0], prev[1], new_hidden, new_cfg)
                return True
        return False

    # Run fixed-point over local pub uses first (so 2-hop / N-hop re-exports resolve before external fallback)
    for _ in range(16):
        changed = False
        for mpath, pm in mods.items():
            ex = mod_exports[mpath]
            for segs, alias, ucfg, udh in pm.pub_uses:
                res = resolve_local(mpath, segs)
                if res is None:
                    continue
                rkind, rpay, rdh, rcfg = res
                eff_dh = udh or rdh
                eff_cfg = combine_cfgs(combine_cfgs(mod_cfgs.get(mpath), ucfg), rcfg)
                if alias == "*":
                    if rkind == "mod":
                        for tname, (tk, tp, tdh, tcfg) in list(mod_exports.get(rpay, {}).items()):
                            if merge_export(
                                ex, tname, (tk, tp, eff_dh or tdh, combine_cfgs(eff_cfg, tcfg))
                            ):
                                changed = True
                else:
                    exp_name = alias if alias else segs[-1]
                    if merge_export(ex, exp_name, (rkind, rpay, eff_dh, eff_cfg)):
                        changed = True
        if not changed:
            break

    # Seed genuinely external `pub use` statements, then run a short fixed-point so
    # multi-hop local re-exports of external items (e.g. lib.rs -> mod shm -> zr_io::shm)
    # resolve to the true external crate target instead of the intermediate module path.
    for _ in range(8):
        changed = False
        for mpath, pm in mods.items():
            ex = mod_exports[mpath]
            for segs, alias, ucfg, udh in pm.pub_uses:
                res = resolve_local(mpath, segs)
                eff_cfg = combine_cfgs(mod_cfgs.get(mpath), ucfg)
                if res is not None:
                    rkind, rpay, rdh, rcfg = res
                    if rkind == "ext":
                        exp_name = alias if alias else segs[-1]
                        if merge_export(ex, exp_name, ("ext", rpay, udh or rdh, combine_cfgs(eff_cfg, rcfg))):
                            changed = True
                    elif alias == "*" and rkind == "mod":
                        for tname, (tk, tp, tdh, tcfg) in list(mod_exports.get(rpay, {}).items()):
                            if tk == "ext":
                                if merge_export(
                                    ex, tname, ("ext", tp, udh or rdh or tdh, combine_cfgs(eff_cfg, combine_cfgs(rcfg, tcfg)))
                                ):
                                    changed = True
                    continue
                # First segment is an external crate (not a known local module path)
                head = segs[0] if segs else ""
                if head in ("crate", "self", "super") or (mpath + (head,)) in mods or (head,) in mods:
                    # Wait for intermediate module's external re-export to populate first
                    continue
                if alias == "*":
                    entry_g = ("::".join(segs) + "::*", udh, eff_cfg)
                    if entry_g not in mod_ext_globs[mpath]:
                        mod_ext_globs[mpath].add(entry_g)
                        changed = True
                else:
                    exp_name = alias if alias else segs[-1]
                    if exp_name not in ex:
                        ex[exp_name] = ("ext", "::".join(segs), udh, eff_cfg)
                        changed = True
        if not changed:
            break

    # Walk public surface starting from crate root `()`
    visible_defs: Dict[Tuple[Tuple[str, ...], str], Tuple[Item, Set[Tuple[str, ...]]]] = {}
    path_cfgs: Dict[Tuple[str, ...], Optional[str]] = {}
    ext_reexports: Dict[Tuple[str, ...], str] = {}
    ext_globs: Set[str] = set()
    visited_walk: Set[Tuple[Tuple[str, ...], Tuple[str, ...]]] = set()

    def record_path_cfg(epath: Tuple[str, ...], cfg: Optional[str]) -> None:
        if epath not in path_cfgs:
            path_cfgs[epath] = cfg
        elif path_cfgs[epath] is not None and cfg is None:
            path_cfgs[epath] = None

    def walk_root(mpath: Tuple[str, ...], prefix: Tuple[str, ...], inherited_cfg: Optional[str]) -> None:
        state = (mpath, prefix)
        if state in visited_walk:
            return
        visited_walk.add(state)
        for glob_s, gdh, _ in sorted(mod_ext_globs.get(mpath, set())):
            if include_hidden or not gdh:
                ext_globs.add(glob_s)
        for name, (ekind, epay, edh, ecfg) in sorted(mod_exports.get(mpath, {}).items()):
            if edh and not include_hidden:
                continue
            epath = prefix + (name,)
            eff_cfg = combine_cfgs(inherited_cfg, ecfg)
            if ekind == "item":
                it: Item = epay
                key = (it.mod_path, it.name)
                if key not in visible_defs:
                    visible_defs[key] = (it, set())
                visible_defs[key][1].add(epath)
                record_path_cfg(epath, eff_cfg)
            elif ekind == "mod":
                walk_root(epay, epath, eff_cfg)
            elif ekind == "ext":
                ext_reexports[epath] = epay
                record_path_cfg(epath, eff_cfg)

    walk_root((), (), None)

    exported: Dict[Tuple[str, ...], Item] = {}
    all_paths: Dict[Tuple[str, ...], Item] = {}
    for (_, _), (it, paths) in visible_defs.items():
        best = min(paths, key=lambda p: (len(p), p))
        # Normalize item's effective cfg across all visible paths to it
        any_uncond = any(path_cfgs.get(p) is None for p in paths)
        if not any_uncond and it.cfg is None:
            it.cfg = path_cfgs.get(best)
        exported[best] = it
        for p in paths:
            all_paths[p] = it

    # Count owned struct/enum name occurrences to safely union split `impl` blocks across modules
    type_name_counts: Dict[str, int] = {}
    for pm in mods.values():
        for it in pm.items.values():
            if it.kind in ("struct", "enum"):
                type_name_counts[it.name] = type_name_counts.get(it.name, 0) + 1

    def collect_impl_members(
        is_const: bool,
    ) -> Dict[Tuple[str, ...], Dict[str, List[ImplMember]]]:
        out: Dict[Tuple[str, ...], Dict[str, List[ImplMember]]] = {}
        for p, it in exported.items():
            if it.kind not in ("struct", "enum"):
                continue
            unique = type_name_counts.get(it.name, 0) <= 1
            found: Dict[str, List[ImplMember]] = {}
            for mp, pm in mods.items():
                if not unique:
                    # Only include defining module or descendant submodules without their own colliding type
                    if mp != it.mod_path:
                        if mp[: len(it.mod_path)] != it.mod_path:
                            continue
                        if it.name in pm.items:
                            continue
                src_map = pm.impl_consts if is_const else pm.impl_methods
                for mname, msig, mdh, mcfg in src_map.get(it.name, []):
                    if mdh:
                        continue
                    eff_cfg = combine_cfgs(mod_cfgs.get(mp), mcfg)
                    norm = normalize_type_str(msig) if is_const else normalize_fn_sig(msig)
                    found.setdefault(mname, []).append(ImplMember(mname, norm, msig, eff_cfg))
            if found:
                out[p] = found
        return out

    def collect_trait_impls() -> Dict[Tuple[str, ...], List[TraitImpl]]:
        out: Dict[Tuple[str, ...], List[TraitImpl]] = {}
        for p, it in exported.items():
            if it.kind not in ("struct", "enum"):
                continue
            unique = type_name_counts.get(it.name, 0) <= 1
            seen_map: Dict[Tuple[str, Optional[str]], TraitImpl] = {}
            for mp, pm in mods.items():
                if not unique:
                    if mp != it.mod_path:
                        if mp[: len(it.mod_path)] != it.mod_path:
                            continue
                        if it.name in pm.items:
                            continue
                for tleaf, tnorm, traw, tdh, tcfg in pm.impl_traits.get(it.name, []):
                    if tdh:
                        continue
                    eff_cfg = combine_cfgs(mod_cfgs.get(mp), tcfg)
                    key = (tnorm, eff_cfg)
                    if key not in seen_map:
                        seen_map[key] = TraitImpl(tleaf, tnorm, traw, eff_cfg)
            if seen_map:
                out[p] = sorted(seen_map.values(), key=lambda x: (x.norm_trait, x.cfg or ""))
        return out

    return CrateApi(
        crate_dir=crate_dir,
        name=crate_name,
        exported=exported,
        all_paths=all_paths,
        path_cfgs=path_cfgs,
        ext_reexports=ext_reexports,
        ext_globs=sorted(ext_globs),
        methods=collect_impl_members(is_const=False),
        consts=collect_impl_members(is_const=True),
        trait_impls=collect_trait_impls(),
    )


def load_workspace(prov: SourceProvider) -> Dict[str, CrateApi]:
    apis: Dict[str, CrateApi] = {}
    for cdir, cname in prov.list_crates():
        apis[cname] = load_crate(prov, cdir, cname)
    return apis


# ---------------------------------------------------------------------------
# Deterministic JSON baseline serialization (for .git-free / shallow CI runs)
# ---------------------------------------------------------------------------


def workspace_to_json_obj(ws: Dict[str, CrateApi]) -> Dict[str, Any]:
    crates_obj: Dict[str, Any] = {}
    for cname, capi in sorted(ws.items()):
        canon_by_obj: Dict[int, str] = {}
        items_obj: Dict[str, Any] = {}
        for p, it in sorted(capi.exported.items()):
            pkey = "::".join(p)
            canon_by_obj[id(it)] = pkey
            row: Dict[str, Any] = {"kind": it.kind, "name": it.name}
            if it.non_exhaustive:
                row["non_exhaustive"] = True
            if it.cfg:
                row["cfg"] = it.cfg
            if it.derives:
                row["derives"] = list(it.derives)
            if it.generics:
                row["generics"] = it.generics
            if it.where_clause:
                row["where_clause"] = it.where_clause
            if it.kind == "struct":
                row["struct_kind"] = it.struct_kind
                if it.fields:
                    row["fields"] = [
                        {
                            "name": f.name,
                            "ty": f.ty,
                            "pub": f.is_pub,
                            **({"cfg": f.cfg} if f.cfg else {}),
                        }
                        for f in it.fields
                    ]
            elif it.kind == "enum":
                if it.variants:
                    row["variants"] = [
                        {
                            "name": v.name,
                            "shape": v.shape,
                            **({"non_exhaustive": True} if v.non_exhaustive else {}),
                            **({"cfg": v.cfg} if v.cfg else {}),
                        }
                        for v in it.variants
                    ]
            elif it.kind == "trait":
                if it.is_unsafe:
                    row["is_unsafe"] = True
                if it.supertraits:
                    row["supertraits"] = it.supertraits
                if it.trait_methods:
                    row["trait_methods"] = [
                        {
                            "name": m.name,
                            "sig": normalize_fn_sig(m.sig),
                            **({"raw_sig": m.sig} if m.sig != normalize_fn_sig(m.sig) else {}),
                            "required": m.required,
                        }
                        for m in it.trait_methods
                    ]
                if it.trait_assoc:
                    row["trait_assoc"] = list(it.trait_assoc)
            else:
                norm_s = normalize_fn_sig(it.sig) if it.kind == "fn" else normalize_type_str(it.sig)
                row["sig"] = norm_s
                if it.sig != norm_s:
                    row["raw_sig"] = it.sig
            items_obj[pkey] = row
        all_paths_obj = {
            "::".join(p): canon_by_obj[id(it)]
            for p, it in sorted(capi.all_paths.items())
            if id(it) in canon_by_obj
        }
        path_cfgs_obj = {
            "::".join(p): cfg for p, cfg in sorted(capi.path_cfgs.items()) if cfg is not None
        }
        ext_re_obj = {"::".join(p): tgt for p, tgt in sorted(capi.ext_reexports.items())}
        methods_obj = {
            "::".join(p): {
                mn: sorted(
                    [
                        {
                            "sig": m.norm_sig,
                            **({"raw_sig": m.raw_sig} if m.raw_sig != m.norm_sig else {}),
                            **({"cfg": m.cfg} if m.cfg else {}),
                        }
                        for m in mlist
                    ],
                    key=lambda x: (x["sig"], x.get("cfg", "")),
                )
                for mn, mlist in sorted(mmap.items())
            }
            for p, mmap in sorted(capi.methods.items())
        }
        consts_obj = {
            "::".join(p): {
                cn: sorted(
                    [
                        {
                            "sig": c.norm_sig,
                            **({"raw_sig": c.raw_sig} if c.raw_sig != c.norm_sig else {}),
                            **({"cfg": c.cfg} if c.cfg else {}),
                        }
                        for c in clist
                    ],
                    key=lambda x: (x["sig"], x.get("cfg", "")),
                )
                for cn, clist in sorted(cmap.items())
            }
            for p, cmap in sorted(capi.consts.items())
        }
        trait_impls_obj = {
            "::".join(p): [
                {
                    "leaf": ti.trait_leaf,
                    "norm": ti.norm_trait,
                    **({"raw": ti.raw_trait} if ti.raw_trait != ti.norm_trait else {}),
                    **({"cfg": ti.cfg} if ti.cfg else {}),
                }
                for ti in tilist
            ]
            for p, tilist in sorted(capi.trait_impls.items())
        }
        c_row: Dict[str, Any] = {
            "crate_dir": capi.crate_dir,
            "items": items_obj,
            "all_paths": all_paths_obj,
        }
        if path_cfgs_obj:
            c_row["path_cfgs"] = path_cfgs_obj
        if ext_re_obj:
            c_row["ext_reexports"] = ext_re_obj
        if capi.ext_globs:
            c_row["ext_globs"] = list(capi.ext_globs)
        if methods_obj:
            c_row["methods"] = methods_obj
        if consts_obj:
            c_row["consts"] = consts_obj
        if trait_impls_obj:
            c_row["trait_impls"] = trait_impls_obj
        crates_obj[cname] = c_row
    return {"schema_version": 2, "crates": crates_obj}


def workspace_from_json_obj(obj: Dict[str, Any]) -> Dict[str, CrateApi]:
    ws: Dict[str, CrateApi] = {}
    for cname, cd in obj.get("crates", {}).items():
        exported: Dict[Tuple[str, ...], Item] = {}
        by_key: Dict[str, Item] = {}
        for pkey, itd in cd.get("items", {}).items():
            pt = tuple(pkey.split("::"))
            it = Item(
                crate=cname,
                mod_path=pt[:-1],
                kind=itd["kind"],
                name=itd["name"],
                non_exhaustive=itd.get("non_exhaustive", False),
                cfg=itd.get("cfg"),
                derives=list(itd.get("derives", [])),
                generics=itd.get("generics", ""),
                where_clause=itd.get("where_clause", ""),
                supertraits=itd.get("supertraits", ""),
                is_unsafe=itd.get("is_unsafe", False),
                struct_kind=itd.get("struct_kind", ""),
                fields=[
                    StructField(f["name"], f["ty"], f["pub"], False, f.get("cfg"))
                    for f in itd.get("fields", [])
                ],
                variants=[
                    EnumVariant(v["name"], v["shape"], v.get("non_exhaustive", False), v.get("cfg"))
                    for v in itd.get("variants", [])
                ],
                trait_methods=[
                    TraitMethod(m["name"], m.get("raw_sig", m["sig"]), m["required"])
                    for m in itd.get("trait_methods", [])
                ],
                trait_assoc=list(itd.get("trait_assoc", [])),
                sig=itd.get("raw_sig", itd.get("sig", "")),
            )
            exported[pt] = it
            by_key[pkey] = it
        all_paths = {
            tuple(pk.split("::")): by_key[canon]
            for pk, canon in cd.get("all_paths", {}).items()
            if canon in by_key
        }
        path_cfgs = {tuple(pk.split("::")): cfg for pk, cfg in cd.get("path_cfgs", {}).items()}
        ext_re = {tuple(pk.split("::")): tgt for pk, tgt in cd.get("ext_reexports", {}).items()}
        methods: Dict[Tuple[str, ...], Dict[str, List[ImplMember]]] = {}
        for pk, mmap in cd.get("methods", {}).items():
            pt = tuple(pk.split("::"))
            methods[pt] = {
                mn: [ImplMember(mn, m["sig"], m.get("raw_sig", m["sig"]), m.get("cfg")) for m in ml]
                for mn, ml in mmap.items()
            }
        consts: Dict[Tuple[str, ...], Dict[str, List[ImplMember]]] = {}
        for pk, cmap in cd.get("consts", {}).items():
            pt = tuple(pk.split("::"))
            consts[pt] = {
                cn: [ImplMember(cn, c["sig"], c.get("raw_sig", c["sig"]), c.get("cfg")) for c in cl]
                for cn, cl in cmap.items()
            }
        trait_impls: Dict[Tuple[str, ...], List[TraitImpl]] = {}
        for pk, til in cd.get("trait_impls", {}).items():
            pt = tuple(pk.split("::"))
            trait_impls[pt] = [
                TraitImpl(ti["leaf"], ti["norm"], ti.get("raw", ti["norm"]), ti.get("cfg"))
                for ti in til
            ]
        ws[cname] = CrateApi(
            crate_dir=cd["crate_dir"],
            name=cname,
            exported=exported,
            all_paths=all_paths,
            path_cfgs=path_cfgs,
            ext_reexports=ext_re,
            ext_globs=list(cd.get("ext_globs", [])),
            methods=methods,
            consts=consts,
            trait_impls=trait_impls,
        )
    return ws


# ---------------------------------------------------------------------------
# Breaking-change comparison against baseline release
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BreakItem:
    symbol: str
    kind: str
    detail: str


def compare_apis(old_ws: Dict[str, CrateApi], new_ws: Dict[str, CrateApi]) -> List[BreakItem]:
    breaks: List[BreakItem] = []

    for cname in sorted(old_ws):
        if cname not in new_ws:
            breaks.append(BreakItem(cname, "removed-crate", f"published crate `{cname}` removed"))
            continue
        old_c = old_ws[cname]
        new_c = new_ws[cname]

        # 1. Check EVERY exported path in old_c.all_paths (including secondary re-export paths)
        for path, oit in sorted(old_c.all_paths.items()):
            pname = "::".join(path)
            fq = f"{cname}::{pname}"
            nit = new_c.all_paths.get(path)
            if nit is None:
                breaks.append(BreakItem(fq, "removed-item", f"removed {oit.kind} `{fq}`"))
                continue
            old_pcfg = old_c.path_cfgs.get(path)
            new_pcfg = new_c.path_cfgs.get(path)
            if old_pcfg is None and new_pcfg is not None:
                breaks.append(
                    BreakItem(fq, "added-cfg-gate", f"`{fq}` gained `#[{new_pcfg}]` gate")
                )

        # 2. Check external re-exports in old_c.ext_reexports
        for path, old_tgt in sorted(old_c.ext_reexports.items()):
            pname = "::".join(path)
            fq = f"{cname}::{pname}"
            if path in new_c.ext_reexports:
                new_tgt = new_c.ext_reexports[path]
                old_leaf = old_tgt.split("::")[-1]
                new_leaf = new_tgt.split("::")[-1]
                if old_leaf != new_leaf:
                    breaks.append(
                        BreakItem(
                            fq,
                            "changed-reexport",
                            f"re-export `{fq}` changed target `{old_tgt}` -> `{new_tgt}`",
                        )
                    )
                old_pcfg = old_c.path_cfgs.get(path)
                new_pcfg = new_c.path_cfgs.get(path)
                if old_pcfg is None and new_pcfg is not None:
                    breaks.append(
                        BreakItem(fq, "added-cfg-gate", f"re-export `{fq}` gained `#[{new_pcfg}]` gate")
                    )
            elif path in new_c.all_paths:
                nit = new_c.all_paths[path]
                breaks.append(
                    BreakItem(
                        fq,
                        "replaced-reexport",
                        f"`{fq}` replaced external re-export `{old_tgt}` with local {nit.kind}",
                    )
                )
            else:
                breaks.append(
                    BreakItem(
                        fq,
                        "removed-reexport",
                        f"removed external re-export `{fq}` (was `{old_tgt}`)",
                    )
                )

        # 3. Check owned item definitions, variants, fields, trait methods, inherent methods & consts
        for path, oit in sorted(old_c.exported.items()):
            pname = "::".join(path)
            fq = f"{cname}::{pname}"
            nit = new_c.all_paths.get(path)
            if nit is None:
                continue  # already reported in step 1
            if nit.kind != oit.kind:
                breaks.append(
                    BreakItem(fq, "changed-kind", f"`{fq}` changed kind {oit.kind} -> {nit.kind}")
                )
                continue

            if oit.kind in ("struct", "enum", "trait"):
                if normalize_type_str(oit.generics) != normalize_type_str(nit.generics):
                    breaks.append(
                        BreakItem(
                            fq,
                            "changed-generics",
                            f"changed generics on `{fq}`: `{oit.generics or '(none)'}` -> `{nit.generics or '(none)'}`",
                        )
                    )
                if normalize_type_str(oit.where_clause) != normalize_type_str(nit.where_clause):
                    breaks.append(
                        BreakItem(
                            fq,
                            "changed-where-clause",
                            f"changed where-clause on `{fq}`: `{oit.where_clause or '(none)'}` -> `{nit.where_clause or '(none)'}`",
                        )
                    )

            if oit.kind == "enum":
                ov = {v.name: v for v in oit.variants}
                nv = {v.name: v for v in nit.variants}
                for vn, v in ov.items():
                    if vn not in nv:
                        breaks.append(
                            BreakItem(f"{fq}::{vn}", "removed-variant", f"removed variant `{fq}::{vn}`")
                        )
                    else:
                        if nv[vn].shape != v.shape:
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{vn}",
                                    "changed-variant",
                                    f"changed variant `{fq}::{vn}`: {v.shape} -> {nv[vn].shape}",
                                )
                            )
                        if v.cfg is None and nv[vn].cfg is not None:
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{vn}",
                                    "added-cfg-gate",
                                    f"variant `{fq}::{vn}` gained `#[{nv[vn].cfg}]` gate",
                                )
                            )
                if not oit.non_exhaustive:
                    added = [vn for vn in nv if vn not in ov]
                    if added:
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-variant-exhaustive",
                                f"added variant(s) {added} to exhaustive enum `{fq}`",
                            )
                        )
                    if nit.non_exhaustive:
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-non-exhaustive",
                                f"added `#[non_exhaustive]` to previously exhaustive enum `{fq}`",
                            )
                        )

            elif oit.kind == "struct":
                of = {f.name: f for f in oit.fields if f.is_pub}
                nf = {f.name: f for f in nit.fields if f.is_pub}
                for fn, f in of.items():
                    if fn not in nf:
                        breaks.append(
                            BreakItem(f"{fq}.{fn}", "removed-field", f"removed pub field `{fq}.{fn}`")
                        )
                    else:
                        if nf[fn].ty != f.ty:
                            breaks.append(
                                BreakItem(
                                    f"{fq}.{fn}",
                                    "changed-field-type",
                                    f"changed pub field `{fq}.{fn}`: `{f.ty}` -> `{nf[fn].ty}`",
                                )
                            )
                        if f.cfg is None and nf[fn].cfg is not None:
                            breaks.append(
                                BreakItem(
                                    f"{fq}.{fn}",
                                    "added-cfg-gate",
                                    f"pub field `{fq}.{fn}` gained `#[{nf[fn].cfg}]` gate",
                                )
                            )
                constructible_old = (
                    len(oit.fields) > 0 and all(f.is_pub for f in oit.fields) and not oit.non_exhaustive
                )
                if constructible_old:
                    added = [f.name for f in nit.fields if f.name not in of]
                    if added:
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-field-constructible",
                                f"added field(s) {added} to externally constructible struct `{fq}`",
                            )
                        )
                    if nit.non_exhaustive:
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-non-exhaustive",
                                f"added `#[non_exhaustive]` to previously constructible struct `{fq}`",
                            )
                        )
                    elif any(not f.is_pub for f in nit.fields):
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-private-field",
                                f"added private field to previously constructible struct `{fq}`",
                            )
                        )

            elif oit.kind == "trait":
                if oit.is_unsafe != nit.is_unsafe:
                    breaks.append(
                        BreakItem(
                            fq,
                            "changed-trait-safety",
                            f"changed trait safety on `{fq}`: unsafe={oit.is_unsafe} -> unsafe={nit.is_unsafe}",
                        )
                    )
                if normalize_type_str(oit.supertraits) != normalize_type_str(nit.supertraits):
                    breaks.append(
                        BreakItem(
                            fq,
                            "changed-supertraits",
                            f"changed supertraits on `{fq}`: `{oit.supertraits or '(none)'}` -> `{nit.supertraits or '(none)'}`",
                        )
                    )
                om = {m.name: m for m in oit.trait_methods}
                nm = {m.name: m for m in nit.trait_methods}
                for mn, m in om.items():
                    if mn not in nm:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "removed-trait-method",
                                f"removed trait method `{fq}::{mn}`",
                            )
                        )
                    elif normalize_fn_sig(nm[mn].sig) != normalize_fn_sig(m.sig):
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "changed-trait-method",
                                f"changed trait method `{fq}::{mn}`: `{m.sig}` -> `{nm[mn].sig}`",
                            )
                        )
                    elif not m.required and nm[mn].required:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "trait-method-now-required",
                                f"trait method `{fq}::{mn}` is now required",
                            )
                        )
                for mn, m in nm.items():
                    if mn not in om and m.required:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "added-required-trait-method",
                                f"added required trait method `{fq}::{mn}`",
                            )
                        )
                oa = set(oit.trait_assoc)
                na = set(nit.trait_assoc)
                for a in sorted(oa - na):
                    breaks.append(
                        BreakItem(fq, "changed-trait-assoc", f"changed/removed associated item `{a}` on `{fq}`")
                    )

            elif oit.kind == "fn":
                if normalize_fn_sig(oit.sig) != normalize_fn_sig(nit.sig):
                    breaks.append(
                        BreakItem(fq, "changed-fn", f"changed fn `{fq}`: `{oit.sig}` -> `{nit.sig}`")
                    )

            elif oit.kind in ("const", "type", "static"):
                if normalize_type_str(oit.sig) != normalize_type_str(nit.sig):
                    breaks.append(
                        BreakItem(
                            fq,
                            f"changed-{oit.kind}",
                            f"changed {oit.kind} `{fq}`: `{oit.sig}` -> `{nit.sig}`",
                        )
                    )

            if oit.kind in ("struct", "enum"):
                new_canon = None
                for np, candidate in new_c.exported.items():
                    if candidate is nit:
                        new_canon = np
                        break
                # Inherent pub methods
                omet = old_c.methods.get(path, {})
                nmet = new_c.methods.get(new_canon, {}) if new_canon is not None else {}
                for mn, omems in sorted(omet.items()):
                    if mn not in nmet:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "removed-method",
                                f"removed inherent method `{fq}::{mn}` (`{omems[0].raw_sig}`)",
                            )
                        )
                    else:
                        nmems = nmet[mn]
                        oset = {m.norm_sig for m in omems}
                        nset = {m.norm_sig for m in nmems}
                        if oset != nset:
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{mn}",
                                    "changed-method",
                                    f"changed inherent method `{fq}::{mn}`: `{omems[0].raw_sig}` -> `{nmems[0].raw_sig}`",
                                )
                            )
                        old_uncond = any(m.cfg is None for m in omems)
                        new_uncond = any(m.cfg is None for m in nmems)
                        if old_uncond and not new_uncond:
                            cfgs = sorted({m.cfg for m in nmems if m.cfg})
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{mn}",
                                    "added-cfg-gate",
                                    f"inherent method `{fq}::{mn}` gained `#[{', '.join(cfgs)}]` gate",
                                )
                            )
                # Inherent pub consts
                ocon = old_c.consts.get(path, {})
                ncon = new_c.consts.get(new_canon, {}) if new_canon is not None else {}
                for cn, omems in sorted(ocon.items()):
                    if cn not in ncon:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{cn}",
                                "removed-impl-const",
                                f"removed inherent const `{fq}::{cn}` (`{omems[0].raw_sig}`)",
                            )
                        )
                    else:
                        nmems = ncon[cn]
                        if {c.norm_sig for c in omems} != {c.norm_sig for c in nmems}:
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{cn}",
                                    "changed-impl-const",
                                    f"changed inherent const `{fq}::{cn}`: `{omems[0].raw_sig}` -> `{nmems[0].raw_sig}`",
                                )
                            )
                        if any(c.cfg is None for c in omems) and not any(c.cfg is None for c in nmems):
                            cfgs = sorted({c.cfg for c in nmems if c.cfg})
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{cn}",
                                    "added-cfg-gate",
                                    f"inherent const `{fq}::{cn}` gained `#[{', '.join(cfgs)}]` gate",
                                )
                            )

                # Derives and explicit trait impls
                old_tis = old_c.trait_impls.get(path, [])
                new_tis = new_c.trait_impls.get(new_canon, []) if new_canon is not None else []
                new_derives_set = set(nit.derives)
                new_uncond_ti_norms = {ti.norm_trait for ti in new_tis if ti.cfg is None}
                new_all_ti_norms = {ti.norm_trait for ti in new_tis}
                new_uncond_ti_leaves = {
                    ti.trait_leaf
                    for ti in new_tis
                    if ti.cfg is None and ti.norm_trait == ti.trait_leaf
                }
                new_all_ti_leaves = {
                    ti.trait_leaf for ti in new_tis if ti.norm_trait == ti.trait_leaf
                }

                for d in oit.derives:
                    if d in new_derives_set:
                        continue
                    if d in new_uncond_ti_leaves or (oit.cfg is not None and d in new_all_ti_leaves):
                        continue
                    breaks.append(
                        BreakItem(
                            fq,
                            "removed-derive",
                            f"removed derived `{d}` implementation from `{fq}`",
                        )
                    )

                old_by_norm: Dict[str, List[TraitImpl]] = {}
                for ti in old_tis:
                    old_by_norm.setdefault(ti.norm_trait, []).append(ti)
                for tnorm, otis in sorted(old_by_norm.items()):
                    covered_by_derive = (
                        tnorm == otis[0].trait_leaf and otis[0].trait_leaf in new_derives_set
                    )
                    if covered_by_derive:
                        continue
                    if tnorm not in new_all_ti_norms:
                        breaks.append(
                            BreakItem(
                                fq,
                                "removed-trait-impl",
                                f"removed trait impl `{otis[0].raw_trait}` from `{fq}`",
                            )
                        )
                    elif any(t.cfg is None for t in otis) and tnorm not in new_uncond_ti_norms:
                        cfgs = sorted({t.cfg for t in new_tis if t.norm_trait == tnorm and t.cfg})
                        breaks.append(
                            BreakItem(
                                fq,
                                "added-cfg-gate",
                                f"trait impl `{otis[0].raw_trait}` for `{fq}` gained `#[{', '.join(cfgs)}]` gate",
                            )
                        )

    return breaks


# ---------------------------------------------------------------------------
# docs/API.md parsing & verification
# ---------------------------------------------------------------------------


@dataclass
class DocEntry:
    crate: str
    path: str
    kind: str
    decision: str
    line_no: int


def compute_summary_counts(ws: Dict[str, CrateApi]) -> Dict[str, int]:
    total_items = sum(len(c.exported) for c in ws.values())
    total_enums = sum(1 for c in ws.values() for it in c.exported.values() if it.kind == "enum")
    total_pstructs = sum(1 for c in ws.values() for it in c.exported.values() if it.has_pub_fields())
    dec_ne = sum(
        1
        for c in ws.values()
        for it in c.exported.values()
        if it.needs_stability_decision() and it.non_exhaustive
    )
    dec_priv = sum(
        1
        for c in ws.values()
        for it in c.exported.values()
        if it.has_pub_fields() and not it.non_exhaustive and it.has_priv_fields()
    )
    dec_frozen = sum(
        1
        for c in ws.values()
        for it in c.exported.values()
        if it.needs_stability_decision()
        and not it.non_exhaustive
        and not (it.kind == "struct" and it.has_priv_fields())
    )
    opaque_unit = sum(
        1
        for c in ws.values()
        for it in c.exported.values()
        if it.kind == "struct" and not it.has_pub_fields()
    )
    total_ne = sum(1 for c in ws.values() for it in c.exported.values() if it.non_exhaustive)
    return {
        "Published crates": len(ws),
        "Externally visible public items": total_items,
        "Public `enum` types": total_enums,
        "Public `struct` types with public fields": total_pstructs,
        "Decisions — `non_exhaustive` (enums & public-field structs)": dec_ne,
        "Decisions — `private-constructor` (public-field structs)": dec_priv,
        "Decisions — `frozen` (enums & public-field structs)": dec_frozen,
        "Opaque / unit structs": opaque_unit,
        "Total `#[non_exhaustive]`": total_ne,
    }


def parse_api_doc(
    text: str,
) -> Tuple[Set[str], Dict[Tuple[str, str], DocEntry], Dict[str, Tuple[int, int]], List[str]]:
    r"""Parses `docs/API.md` summary table, crate sections, and item rows."""
    crates_seen: Set[str] = set()
    entries: Dict[Tuple[str, str], DocEntry] = {}
    summary: Dict[str, Tuple[int, int]] = {}  # label -> (value, line_no)
    errors: List[str] = []
    cur_crate: Optional[str] = None
    in_summary = False

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("## "):
            in_summary = line == "## Summary"
            m_hdr = re.match(r"^##\s+`?([a-z0-9_-]+)`?(?:\s|$)", line)
            if m_hdr and m_hdr.group(1).startswith("zero-rs"):
                cur_crate = m_hdr.group(1)
                crates_seen.add(cur_crate)
            else:
                cur_crate = None
            continue
        if in_summary and line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 2 and cells[0].lower() != "metric" and not set(cells[0]) <= {"-", ":", " "}:
                m_num = re.match(r"^([0-9,]+)$", cells[1])
                if m_num:
                    summary[cells[0]] = (int(m_num.group(1).replace(",", "")), ln)
            continue
        if cur_crate is None or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        first = cells[0]
        if first.lower() in ("item", "symbol", "path") or set(first) <= {"-", ":", " "}:
            continue
        item_path = first.strip("`").strip()
        kind = cells[1].strip("`").strip()
        decision = cells[2].strip("`").strip()
        if not item_path or not kind:
            continue
        key = (cur_crate, item_path)
        if key in entries:
            errors.append(f"docs/API.md:{ln}: duplicate entry `{cur_crate}::{item_path}`")
        entries[key] = DocEntry(cur_crate, item_path, kind, decision, ln)

    return crates_seen, entries, summary, errors


def check_api_doc(
    ws: Dict[str, CrateApi], doc_text: str, base_ws: Optional[Dict[str, CrateApi]] = None
) -> List[str]:
    crates_seen, entries, summary, errors = parse_api_doc(doc_text)

    # Cross-check summary table counts when a ## Summary table is present
    if summary:
        expected = compute_summary_counts(ws)
        for label, (got, ln) in summary.items():
            for exp_key, exp_val in expected.items():
                if label == exp_key or (exp_key == "Opaque / unit structs" and label.startswith("Opaque / unit structs")):
                    if got != exp_val:
                        errors.append(
                            f"docs/API.md:{ln}: summary metric `{label}` says {got}, actual is {exp_val}"
                        )
                    break

    for cname, capi in sorted(ws.items()):
        if cname not in crates_seen:
            errors.append(f"docs/API.md: missing crate section `## `{cname}``")
            continue
        live_paths: Set[str] = set()
        for path, it in sorted(capi.exported.items()):
            pname = "::".join(path)
            live_paths.add(pname)
            entry = entries.get((cname, pname))
            if entry is None:
                errors.append(
                    f"docs/API.md: missing {it.kind} `{cname}::{pname}` ({it.file_rel})"
                )
                continue
            if entry.kind != it.kind:
                errors.append(
                    f"docs/API.md:{entry.line_no}: `{cname}::{pname}` kind mismatch: "
                    f"doc says `{entry.kind}`, source is `{it.kind}`"
                )
            if it.needs_stability_decision():
                if entry.decision not in VALID_DECISIONS:
                    errors.append(
                        f"docs/API.md:{entry.line_no}: `{cname}::{pname}` ({it.kind}) must have "
                        f"stability decision in {sorted(VALID_DECISIONS)}, got `{entry.decision}`"
                    )
                elif entry.decision == "non_exhaustive" and not it.non_exhaustive:
                    errors.append(
                        f"docs/API.md:{entry.line_no}: `{cname}::{pname}` is marked `non_exhaustive` "
                        f"in docs/API.md but lacks `#[non_exhaustive]` in {it.file_rel}"
                    )
                elif entry.decision == "private-constructor":
                    if it.kind != "struct" or not it.has_priv_fields():
                        errors.append(
                            f"docs/API.md:{entry.line_no}: `{cname}::{pname}` is marked "
                            f"`private-constructor` but has no private fields in {it.file_rel}"
                        )
                elif entry.decision == "frozen" and it.non_exhaustive:
                    errors.append(
                        f"docs/API.md:{entry.line_no}: `{cname}::{pname}` is marked `frozen` in "
                        f"docs/API.md but carries `#[non_exhaustive]` in {it.file_rel}"
                    )
                elif entry.decision == "frozen" and it.kind == "enum" and base_ws is not None:
                    base_c = base_ws.get(cname)
                    oit = base_c.all_paths.get(path) if base_c is not None else None
                    if oit is not None and oit.kind == "enum":
                        old_vnames = {ov.name for ov in oit.variants}
                        added_v = [v.name for v in it.variants if v.name not in old_vnames]
                        if added_v:
                            errors.append(
                                f"docs/API.md:{entry.line_no}: `{cname}::{pname}` is marked `frozen` "
                                f"in docs/API.md but gained variant(s) {added_v} since the baseline; "
                                f"evolving enums must carry `#[non_exhaustive]` (`non_exhaustive`)"
                            )
            elif it.kind == "struct":
                if entry.decision not in NON_FIELD_STRUCT_DECISIONS and entry.decision != "private-constructor":
                    errors.append(
                        f"docs/API.md:{entry.line_no}: struct `{cname}::{pname}` has invalid "
                        f"decision `{entry.decision}`"
                    )
                if entry.decision == "non_exhaustive" and not it.non_exhaustive:
                    errors.append(
                        f"docs/API.md:{entry.line_no}: `{cname}::{pname}` is marked `non_exhaustive` "
                        f"in docs/API.md but lacks `#[non_exhaustive]` in {it.file_rel}"
                    )

        for (ec, ep), entry in sorted(entries.items()):
            if ec == cname and ep not in live_paths:
                errors.append(
                    f"docs/API.md:{entry.line_no}: stale entry `{cname}::{ep}` no longer exists in source"
                )

    for ec in sorted(crates_seen):
        if ec not in ws:
            errors.append(f"docs/API.md: stale crate section `## `{ec}`` is not a published crate")

    return errors


# ---------------------------------------------------------------------------
# Facade (`zero-rs`) reachability verification
# ---------------------------------------------------------------------------

FACADE_CHECK_TARGETS: List[Tuple[str, Set[str]]] = [
    ("zero-rs-runtime", set()),
    ("zero-rs-server", {"server"}),
    ("zero-rs-client", {"client"}),
]

_RUST_PRIMITIVES_AND_KEYWORDS: Set[str] = {
    "bool",
    "char",
    "str",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "f32",
    "f64",
    "Self",
    "self",
    "super",
    "crate",
    "fn",
    "const",
    "static",
    "let",
    "mut",
    "ref",
    "dyn",
    "impl",
    "for",
    "where",
    "as",
    "in",
    "unsafe",
    "async",
    "extern",
    "pub",
    "type",
    "struct",
    "enum",
    "trait",
    "true",
    "false",
    "move",
    "return",
    "match",
}

_STD_PRELUDE_AND_COMMON: Set[str] = {
    "Option",
    "Some",
    "None",
    "Result",
    "Ok",
    "Err",
    "Vec",
    "String",
    "Box",
    "Arc",
    "Rc",
    "Weak",
    "Cow",
    "Send",
    "Sync",
    "Sized",
    "Unpin",
    "Copy",
    "Clone",
    "Debug",
    "Default",
    "Display",
    "Error",
    "Eq",
    "PartialEq",
    "Ord",
    "PartialOrd",
    "Hash",
    "Hasher",
    "Iterator",
    "DoubleEndedIterator",
    "ExactSizeIterator",
    "IntoIterator",
    "From",
    "Into",
    "TryFrom",
    "TryInto",
    "AsRef",
    "AsMut",
    "Borrow",
    "BorrowMut",
    "Deref",
    "DerefMut",
    "Drop",
    "Fn",
    "FnMut",
    "FnOnce",
    "Future",
    "Pin",
    "PhantomData",
    "ToOwned",
    "ToString",
    "Ordering",
    "Duration",
    "Instant",
    "SystemTime",
    "Path",
    "PathBuf",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "TcpListener",
    "TcpStream",
    "UdpSocket",
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "BinaryHeap",
    "LinkedList",
    "Range",
    "RangeFrom",
    "RangeTo",
    "RangeFull",
    "RangeInclusive",
    "Bound",
    "Formatter",
    "Arguments",
    "Mutex",
    "MutexGuard",
    "RwLock",
    "RwLockReadGuard",
    "RwLockWriteGuard",
    "Condvar",
    "Barrier",
    "Once",
    "OnceLock",
    "Cell",
    "RefCell",
    "AtomicBool",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicIsize",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
    "AtomicPtr",
    "NonZeroU8",
    "NonZeroU16",
    "NonZeroU32",
    "NonZeroU64",
    "NonZeroU128",
    "NonZeroUsize",
    "NonZeroI64",
    "JoinHandle",
    "Thread",
    "ThreadId",
    "Read",
    "Write",
    "Seek",
    "BufRead",
    "BufReader",
    "BufWriter",
    "Cursor",
    "SeekFrom",
    "File",
    "Metadata",
    "OpenOptions",
    "ErrorKind",
    "MaybeUninit",
    "ManuallyDrop",
    "NonNull",
    "Layout",
    "TypeId",
    "Any",
    "Infallible",
    "ControlFlow",
    "Poll",
    "Context",
    "Waker",
    "RawFd",
    "OwnedFd",
    "BorrowedFd",
    "OsStr",
    "OsString",
    "CStr",
    "CString",
    "ExitCode",
    "ExitStatus",
    "Command",
    "Child",
    "Output",
    "Stdio",
    "BuildHasher",
    "RandomState",
    "WriteColor",
    "Add",
    "Sub",
    "Mul",
    "Div",
    "Rem",
    "Neg",
    "Not",
    "BitAnd",
    "BitOr",
    "BitXor",
    "Shl",
    "Shr",
    "Index",
    "IndexMut",
    "Extend",
    "FromIterator",
    "FromStr",
    "UnwindSafe",
    "RefUnwindSafe",
    "Pointer",
    "LowerHex",
    "UpperHex",
    "Binary",
    "Octal",
}

_STD_ROOTS: Set[str] = {"std", "core", "alloc"}


def _split_top_args(expr: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            s = "".join(cur).strip()
            if s:
                parts.append(s)
            cur = []
            continue
        cur.append(ch)
    s = "".join(cur).strip()
    if s:
        parts.append(s)
    return parts


def _eval_cfg_expr(expr: str, features: Set[str]) -> bool:
    s = expr.strip()
    if not s:
        return True
    if s.startswith("cfg(") and s.endswith(")"):
        s = s[4:-1].strip()
    if s.startswith("all(") and s.endswith(")"):
        return all(_eval_cfg_expr(p, features) for p in _split_top_args(s[4:-1]))
    if s.startswith("any(") and s.endswith(")"):
        return any(_eval_cfg_expr(p, features) for p in _split_top_args(s[4:-1]))
    if s.startswith("not(") and s.endswith(")"):
        inner = s[4:-1].strip()
        if inner.startswith("feature"):
            return not _eval_cfg_expr(inner, features)
        if inner.startswith("all(") and "test" in inner:
            return True
        return not _eval_cfg_expr(inner, features)
    m_feat = re.match(r'^feature\s*=\s*"([^"]+)"$', s)
    if m_feat:
        return m_feat.group(1) in features
    # Conservatively treat platform/target/loom predicates as active for reachability
    return True


def _cfg_active(cfg_str: Optional[str], features: Set[str]) -> bool:
    if not cfg_str:
        return True
    return all(_eval_cfg_expr(part, features) for part in cfg_str.split("; "))


def _parse_workspace_crate_aliases(prov: SourceProvider) -> Tuple[Dict[str, str], Set[str]]:
    aliases: Dict[str, str] = {}
    ext_crates: Set[str] = set()
    for _, cname in prov.list_crates():
        aliases[cname.replace("-", "_")] = cname
    root_toml = prov.read_file("Cargo.toml")
    if root_toml:
        if tomllib is not None:
            try:
                parsed = tomllib.loads(root_toml)
                deps = parsed.get("workspace", {}).get("dependencies", {})
                for dep_key, val in deps.items():
                    ident = dep_key.replace("-", "_")
                    if isinstance(val, dict) and "package" in val and "path" in val:
                        aliases[ident] = str(val["package"])
                    elif isinstance(val, dict) and "path" in val:
                        aliases[ident] = dep_key
                    else:
                        ext_crates.add(ident)
            except Exception:
                pass
        else:
            in_deps = False
            for raw in root_toml.splitlines():
                line = re.sub(r"#.*$", "", raw).strip()
                if not line:
                    continue
                m_sec = re.match(r"^\[+([^\]]+)\]+$", line)
                if m_sec:
                    in_deps = m_sec.group(1).strip() == "workspace.dependencies"
                    continue
                if not in_deps:
                    continue
                m_pkg = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*package\s*=\s*"([^"]+)"', line)
                if m_pkg:
                    aliases[m_pkg.group(1).replace("-", "_")] = m_pkg.group(2)
                    continue
                m_eq = re.match(r"^([A-Za-z0-9_-]+)\s*=", line)
                if m_eq:
                    ident = m_eq.group(1).replace("-", "_")
                    if ident not in aliases:
                        ext_crates.add(ident)
    return aliases, ext_crates


def _load_crate_for_reachability(
    prov: SourceProvider, crate_dir: str, crate_name: str
) -> CrateApi:
    """Loads a crate including `#[doc(hidden)]` and `#[cfg(not(all(test, ...)))]` items."""
    global _INCLUDE_NOT_ALL_TEST
    prev = _INCLUDE_NOT_ALL_TEST
    _INCLUDE_NOT_ALL_TEST = True
    try:
        return load_crate(prov, crate_dir, crate_name, include_hidden=True)
    finally:
        _INCLUDE_NOT_ALL_TEST = prev


def _collect_facade_reachability(
    prov: SourceProvider,
    facade_dir: str,
    ws_aliases: Dict[str, str],
    ext_crates: Set[str],
    reach_crates: Dict[str, CrateApi],
    features: Set[str],
) -> Tuple[Set[str], Dict[str, Set[str]], Set[str], Set[str]]:
    """Returns (glob_ws_crates, ws_item_names, reexported_ext_crates, all_visible_names) for `zero-rs`."""
    facade_api = _load_crate_for_reachability(prov, facade_dir, "zero-rs")
    glob_ws_crates: Set[str] = set()
    ws_item_names: Dict[str, Set[str]] = {}
    reexported_ext_crates: Set[str] = set()
    all_visible_names: Set[str] = set()

    # Walk zero-rs modules directly with their feature cfg gates so feature-gated
    # `pub mod` globs are only considered active when `features` enables them.
    lib_txt = prov.read_file(f"{facade_dir}/src/lib.rs") or ""
    toks = tokenize(lib_txt)
    root_pm = parse_module_tokens("zero-rs", (), f"{facade_dir}/src/lib.rs", toks, 0, len(toks))

    def walk_facade_mod(pm: ParsedMod, inherited_cfg: Optional[str]) -> None:
        for segs, alias, ucfg, _ in pm.pub_uses:
            eff_cfg = combine_cfgs(inherited_cfg, ucfg)
            if not _cfg_active(eff_cfg, features) or not segs:
                continue
            head = segs[0]
            if head in ws_aliases:
                tgt_crate = ws_aliases[head]
                if alias == "*" and len(segs) == 1:
                    glob_ws_crates.add(tgt_crate)
                    capi = reach_crates.get(tgt_crate)
                    if capi is not None:
                        for p in capi.exported:
                            all_visible_names.add(p[-1])
                            ws_item_names.setdefault(tgt_crate, set()).add(p[-1])
                        for p in capi.ext_reexports:
                            all_visible_names.add(p[-1])
                            ws_item_names.setdefault(tgt_crate, set()).add(p[-1])
                            if p[0] in ext_crates and len(p) == 1:
                                reexported_ext_crates.add(p[0])
                        for g in capi.ext_globs:
                            g_head = g.split("::")[0]
                            if g_head in ws_aliases:
                                glob_ws_crates.add(ws_aliases[g_head])
                elif alias == "*":
                    all_visible_names.add(segs[-1])
                    ws_item_names.setdefault(tgt_crate, set()).add(segs[-1])
                else:
                    exp_name = alias if alias else segs[-1]
                    orig_name = segs[-1]
                    all_visible_names.add(exp_name)
                    ws_item_names.setdefault(tgt_crate, set()).add(orig_name)
                    ws_item_names.setdefault(tgt_crate, set()).add(exp_name)
            elif head in ext_crates:
                if len(segs) == 1:
                    reexported_ext_crates.add(head)
                    all_visible_names.add(alias if alias else head)
                elif alias != "*":
                    all_visible_names.add(alias if alias else segs[-1])
        for sm, (scfg, _) in pm.pub_mods.items():
            eff_cfg = combine_cfgs(inherited_cfg, scfg)
            if not _cfg_active(eff_cfg, features):
                continue
            if sm in pm.inline_mods:
                walk_facade_mod(pm.inline_mods[sm], eff_cfg)

    walk_facade_mod(root_pm, None)

    # Also include any direct ext_reexports resolved by load_crate (e.g. `pub use bytes;`)
    # when their effective path_cfg is active.
    for epath, epay in facade_api.ext_reexports.items():
        if not _cfg_active(facade_api.path_cfgs.get(epath), features):
            continue
        all_visible_names.add(epath[-1])
        tgt_head = epay.split("::")[0]
        tgt_leaf = epay.split("::")[-1]
        if tgt_head in ws_aliases:
            ws_item_names.setdefault(ws_aliases[tgt_head], set()).add(tgt_leaf)
        elif tgt_head in ext_crates and "::" not in epay:
            reexported_ext_crates.add(tgt_head)

    # Follow transitive workspace globs (e.g. `zr_transport` -> `pub use rustls;`)
    # and populate all_visible_names / reexported_ext_crates.
    seen_ws: Set[str] = set()
    queue = list(glob_ws_crates)
    while queue:
        wc = queue.pop()
        if wc in seen_ws:
            continue
        seen_ws.add(wc)
        capi = reach_crates.get(wc)
        if capi is None:
            continue
        for p in capi.exported:
            all_visible_names.add(p[-1])
            ws_item_names.setdefault(wc, set()).add(p[-1])
        for p, epay in capi.ext_reexports.items():
            all_visible_names.add(p[-1])
            ws_item_names.setdefault(wc, set()).add(p[-1])
            ep_head = epay.split("::")[0]
            if ep_head in ext_crates and "::" not in epay:
                reexported_ext_crates.add(ep_head)
            elif ep_head in ws_aliases:
                ws_item_names.setdefault(ws_aliases[ep_head], set()).add(epay.split("::")[-1])
        for g in capi.ext_globs:
            g_head = g.split("::")[0]
            if g_head in ws_aliases and ws_aliases[g_head] not in seen_ws:
                glob_ws_crates.add(ws_aliases[g_head])
                queue.append(ws_aliases[g_head])
            elif g_head in ext_crates:
                reexported_ext_crates.add(g_head)

    return glob_ws_crates, ws_item_names, reexported_ext_crates, all_visible_names


def _extract_generic_params(text: str) -> Set[str]:
    names: Set[str] = set()
    toks = tokenize(text)
    i = 0
    n = len(toks)
    while i < n:
        if toks[i].val == "<":
            close = skip_generics(toks, i)
            for part in split_top_level(toks[i + 1 : close - 1], ","):
                if not part:
                    continue
                if part[0].kind == "LIFETIME":
                    continue
                if part[0].val == "const" and len(part) > 1 and part[1].kind == "IDENT":
                    names.add(part[1].val)
                elif part[0].kind == "IDENT":
                    names.add(part[0].val)
            i = close
            continue
        i += 1
    return names


def _extract_type_paths_from_expr(expr: str) -> List[List[str]]:
    """Extracts maximal `A::B::C` identifier paths from a Rust type expression."""
    paths: List[List[str]] = []
    toks = tokenize(expr)
    i = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        # Skip `for<'a>` binder headers
        if t.val == "for" and i + 1 < n and toks[i + 1].val == "<":
            i = skip_generics(toks, i + 1)
            continue
        # Skip associated-type binding names `Item = Foo` inside `<...>`
        if (
            t.kind == "IDENT"
            and i + 1 < n
            and toks[i + 1].val == "="
            and (i == 0 or toks[i - 1].val in ("<", ","))
        ):
            i += 2
            continue
        if t.kind == "IDENT" and t.val not in _RUST_PRIMITIVES_AND_KEYWORDS:
            segs = [t.val]
            j = i + 1
            while j + 1 < n and toks[j].val == "::" and toks[j + 1].kind == "IDENT":
                segs.append(toks[j + 1].val)
                j += 2
            paths.append(segs)
            i = j
            continue
        i += 1
    return paths


def _extract_fn_type_paths(sig: str, outer_generics: Set[str]) -> Tuple[List[List[str]], Set[str]]:
    toks = tokenize(sig)
    n = len(toks)
    i = 0
    while i < n and toks[i].val in ("const", "async", "unsafe", "extern"):
        if toks[i].val == "extern" and i + 1 < n and toks[i + 1].kind == "STR":
            i += 2
        else:
            i += 1
    if i >= n or toks[i].val != "fn":
        return _extract_type_paths_from_expr(sig), set(outer_generics)
    i += 2  # skip `fn <name>`
    g_start = i
    i = skip_generics(toks, i)
    gen_str = toks_to_str(toks[g_start:i])
    scoped = set(outer_generics) | _extract_generic_params(gen_str)
    type_exprs: List[str] = [gen_str] if gen_str else []
    if i < n and toks[i].val == "(":
        close = find_matching(toks, i, "(", ")")
        for ptoks in split_top_level(toks[i + 1 : close], ","):
            vals = [t.val for t in ptoks]
            if vals in (["self"], ["mut", "self"]) or (
                vals and vals[-1] == "self" and vals[0] == "&"
            ):
                continue
            colon_idx = None
            dp = db = dc = da = 0
            for idx_p, pt in enumerate(ptoks):
                v = pt.val
                if v == ":" and dp == 0 and db == 0 and dc == 0 and da == 0:
                    colon_idx = idx_p
                    break
                if v == "(":
                    dp += 1
                elif v == ")":
                    dp = max(0, dp - 1)
                elif v == "[":
                    db += 1
                elif v == "]":
                    db = max(0, db - 1)
                elif v == "{":
                    dc += 1
                elif v == "}":
                    dc = max(0, dc - 1)
                elif v == "<":
                    da += 1
                elif v == ">":
                    da = max(0, da - 1)
                elif v == ">>":
                    da = max(0, da - 2)
            if colon_idx is not None:
                type_exprs.append(toks_to_str(ptoks[colon_idx + 1 :]))
            else:
                type_exprs.append(toks_to_str(ptoks))
        i = close + 1
    if i < n:
        type_exprs.append(toks_to_str(toks[i:]))
    paths: List[List[str]] = []
    for expr in type_exprs:
        paths.extend(_extract_type_paths_from_expr(expr))
    return paths, scoped


def _extract_variant_type_paths(shape: str) -> List[List[str]]:
    if shape == "unit":
        return []
    if shape.startswith("tuple(") and shape.endswith(")"):
        return _extract_type_paths_from_expr(shape[6:-1])
    if shape.startswith("struct{") and shape.endswith("}"):
        paths: List[List[str]] = []
        toks = tokenize(shape[7:-1])
        for ptoks in split_top_level(toks, ","):
            if len(ptoks) >= 2 and ptoks[1].val == ":":
                paths.extend(_extract_type_paths_from_expr(toks_to_str(ptoks[2:])))
            else:
                paths.extend(_extract_type_paths_from_expr(toks_to_str(ptoks)))
        return paths
    return _extract_type_paths_from_expr(shape)


def _extract_const_type(sig: str) -> str:
    toks = tokenize(sig)
    dp = db = dc = da = 0
    colon = None
    eq = len(toks)
    for idx, t in enumerate(toks):
        v = t.val
        if dp == 0 and db == 0 and dc == 0 and da == 0:
            if v == ":" and colon is None:
                colon = idx
            elif v == "=":
                eq = idx
                break
        if v == "(":
            dp += 1
        elif v == ")":
            dp = max(0, dp - 1)
        elif v == "[":
            db += 1
        elif v == "]":
            db = max(0, db - 1)
        elif v == "{":
            dc += 1
        elif v == "}":
            dc = max(0, dc - 1)
        elif v == "<":
            da += 1
        elif v == ">":
            da = max(0, da - 1)
        elif v == ">>":
            da = max(0, da - 2)
    if colon is not None:
        return toks_to_str(toks[colon + 1 : eq])
    return ""


def _build_local_import_map(prov: SourceProvider, cdir: str, cname: str) -> Dict[Tuple[Tuple[str, ...], str], List[str]]:
    """Maps `(mod_path, local_name)` to source `use` path segments for unqualified type lookup."""
    imports: Dict[Tuple[Tuple[str, ...], str], List[str]] = {}
    visited_files: Set[Tuple[str, ...]] = set()

    def scan_mod(mod_path: Tuple[str, ...], file_rel: str) -> None:
        if mod_path in visited_files:
            return
        visited_files.add(mod_path)
        txt = prov.read_file(file_rel)
        if txt is None:
            return
        toks = tokenize(txt)
        i = 0
        n = len(toks)
        while i < n:
            if toks[i].val == "#":
                i, _ = parse_attrs(toks, i)
                continue
            if toks[i].val == "pub":
                i, _ = parse_visibility(toks, i)
                continue
            if toks[i].val == "use":
                u_start = i + 1
                while i < n and toks[i].val != ";":
                    if toks[i].val == "{":
                        i = find_matching(toks, i, "{", "}") + 1
                    else:
                        i += 1
                for segs, alias in expand_use_tree(toks, u_start, i, []):
                    if segs and alias != "*":
                        local = alias if alias else segs[-1]
                        imports[(mod_path, local)] = segs
                i += 1
                continue
            if toks[i].val == "mod" and i + 1 < n and toks[i + 1].kind == "IDENT":
                mname = toks[i + 1].val
                i += 2
                if i < n and toks[i].val == "{":
                    close = find_matching(toks, i, "{", "}")
                    i = close + 1
                elif i < n and toks[i].val == ";":
                    i += 1
                base_dir = os.path.dirname(file_rel)
                is_root = os.path.basename(file_rel) in ("lib.rs", "mod.rs")
                sub_dir = (
                    base_dir
                    if is_root
                    else os.path.join(base_dir, os.path.splitext(os.path.basename(file_rel))[0])
                )
                c1 = f"{sub_dir}/{mname}.rs"
                c2 = f"{sub_dir}/{mname}/mod.rs"
                if prov.read_file(c1) is not None:
                    scan_mod(mod_path + (mname,), c1)
                elif prov.read_file(c2) is not None:
                    scan_mod(mod_path + (mname,), c2)
                continue
            if toks[i].val == "{":
                i = find_matching(toks, i, "{", "}") + 1
                continue
            i += 1

    scan_mod((), f"{cdir}/src/lib.rs")
    return imports


def _is_exported_name(capi: CrateApi, name: str) -> bool:
    return any(p[-1] == name for p in capi.exported) or any(
        p[-1] == name for p in capi.ext_reexports
    )


def check_facade_reachability(
    ws: Dict[str, CrateApi],
    prov: SourceProvider,
    targets: Optional[List[Tuple[str, Set[str]]]] = None,
) -> List[str]:
    """Verifies every workspace or third-party type in public signatures of
    `zero-rs-runtime` (default), `zero-rs-server` (`server`), and
    `zero-rs-client` (`client`) is reachable through the `zero-rs` facade."""
    if "zero-rs" not in ws:
        return []
    facade_dir = ws["zero-rs"].crate_dir
    ws_aliases, ext_crates = _parse_workspace_crate_aliases(prov)
    crate_dirs = {cname: cdir for cdir, cname in prov.list_crates()}

    # Build reachability-enhanced views for workspace crates (handles
    # `#[cfg(not(all(test, loom)))]` and `#[doc(hidden)]` re-exports without
    # altering `ws` or `docs/API.md`).
    reach_crates: Dict[str, CrateApi] = {}
    for cname, cdir in crate_dirs.items():
        if cname == "zero-rs":
            continue
        reach_crates[cname] = _load_crate_for_reachability(prov, cdir, cname)

    errors: List[str] = []
    check_list = targets if targets is not None else FACADE_CHECK_TARGETS
    for cname, features in check_list:
        capi = ws.get(cname)
        if capi is None:
            continue
        glob_ws, ws_items, reexp_ext, visible_names = _collect_facade_reachability(
            prov, facade_dir, ws_aliases, ext_crates, reach_crates, features
        )
        local_imports = _build_local_import_map(prov, capi.crate_dir, cname)
        reach_self = reach_crates.get(cname, capi)
        # Names that are definitely exported by `cname` (including ext_reexports & hidden/not-all-test)
        self_exported_names: Set[str] = {p[-1] for p in reach_self.exported} | {
            p[-1] for p in reach_self.ext_reexports
        }
        seen_errs: Set[Tuple[str, str]] = set()

        def check_path(
            owner: str,
            mod_path: Tuple[str, ...],
            segs: List[str],
            scoped_generics: Set[str],
        ) -> None:
            if not segs:
                return
            head = segs[0]
            if head in _STD_ROOTS or head in _RUST_PRIMITIVES_AND_KEYWORDS:
                return
            if head in scoped_generics:
                return
            # Qualified with a workspace crate alias (`zr_state::Reader`, ...)
            if head in ws_aliases:
                tgt_crate = ws_aliases[head]
                if len(segs) == 1:
                    return
                item_name = segs[-1]
                # Skip module-only or macro references that aren't type/trait items
                if item_name.islower() and "_" in item_name or item_name.islower():
                    return
                if tgt_crate in glob_ws:
                    return
                if item_name in ws_items.get(tgt_crate, set()):
                    return
                key = (owner, f"{head}::{item_name}")
                if key not in seen_errs:
                    seen_errs.add(key)
                    errors.append(
                        f"zero-rs facade ({cname}, features={sorted(features) or ['default']}): "
                        f"`{owner}` references `{ '::'.join(segs) }` from `{tgt_crate}`, "
                        f"which is not reachable from `zero-rs`"
                    )
                return
            # Qualified with a third-party external crate (`bytes::Bytes`, `rustls::...`)
            if head in ext_crates:
                if head in reexp_ext:
                    return
                key = (owner, f"{head}::{'::'.join(segs[1:])}" if len(segs) > 1 else head)
                if key not in seen_errs:
                    seen_errs.add(key)
                    errors.append(
                        f"zero-rs facade ({cname}, features={sorted(features) or ['default']}): "
                        f"`{owner}` references external type `{'::'.join(segs)}`, "
                        f"and `{head}` is not re-exported by `zero-rs`"
                    )
                return
            # Unqualified or relative type reference: skip lowercase module/fn/const names
            # and all-caps constants, focus on CamelCase type/trait names.
            if not head[0].isupper():
                return
            if len(segs) == 1 and head in _STD_PRELUDE_AND_COMMON:
                return
            # Already exported by `cname` (or re-exported by `zero-rs`)
            if head in self_exported_names:
                return
            if head in visible_names:
                return
            # Check defining module's imports to see if it came from a workspace/external crate
            imp = local_imports.get((mod_path, head))
            if imp is not None and imp[0] in _STD_ROOTS:
                return
            if imp is not None and imp[0] in ws_aliases:
                tgt_crate = ws_aliases[imp[0]]
                orig_name = imp[-1]
                if tgt_crate in glob_ws or orig_name in ws_items.get(tgt_crate, set()):
                    return
                key = (owner, f"{imp[0]}::{orig_name}")
                if key not in seen_errs:
                    seen_errs.add(key)
                    errors.append(
                        f"zero-rs facade ({cname}, features={sorted(features) or ['default']}): "
                        f"`{owner}` references `{head}` (`{'::'.join(imp)}`) from `{tgt_crate}`, "
                        f"which is not reachable from `zero-rs`"
                    )
                return
            if imp is not None and imp[0] in ext_crates:
                if imp[0] in reexp_ext:
                    return
                key = (owner, f"{imp[0]}::{imp[-1]}")
                if key not in seen_errs:
                    seen_errs.add(key)
                    errors.append(
                        f"zero-rs facade ({cname}, features={sorted(features) or ['default']}): "
                        f"`{owner}` references external type `{head}` (`{'::'.join(imp)}`), "
                        f"and `{imp[0]}` is not re-exported by `zero-rs`"
                    )
                return
            # Otherwise: an un-re-exported type local to `cname` (like `SegmentDiskStats`)
            if len(segs) == 1 and not head.isupper():
                key = (owner, head)
                if key not in seen_errs:
                    seen_errs.add(key)
                    errors.append(
                        f"zero-rs facade ({cname}, features={sorted(features) or ['default']}): "
                        f"`{owner}` references `{head}`, which is not re-exported by `{cname}` or `zero-rs`"
                    )

        for path, it in sorted(capi.exported.items()):
            if not _cfg_active(it.cfg, features):
                continue
            fq = f"{cname}::{'::'.join(path)}"
            base_generics = _extract_generic_params(it.generics)
            if it.where_clause:
                for segs in _extract_type_paths_from_expr(it.where_clause):
                    check_path(fq, it.mod_path, segs, base_generics)
            if it.generics:
                for segs in _extract_type_paths_from_expr(it.generics):
                    check_path(fq, it.mod_path, segs, base_generics)
            if it.kind == "struct":
                for f in it.fields:
                    if f.is_pub and not f.doc_hidden and _cfg_active(f.cfg, features):
                        for segs in _extract_type_paths_from_expr(f.ty):
                            check_path(f"{fq}.{f.name}", it.mod_path, segs, base_generics)
            elif it.kind == "enum":
                for v in it.variants:
                    if _cfg_active(v.cfg, features):
                        for segs in _extract_variant_type_paths(v.shape):
                            check_path(f"{fq}::{v.name}", it.mod_path, segs, base_generics)
            elif it.kind == "trait":
                if it.supertraits:
                    for segs in _extract_type_paths_from_expr(it.supertraits):
                        check_path(fq, it.mod_path, segs, base_generics)
                for ta in it.trait_assoc:
                    for segs in _extract_type_paths_from_expr(ta):
                        check_path(fq, it.mod_path, segs, base_generics)
                for tm in it.trait_methods:
                    mpaths, mgen = _extract_fn_type_paths(tm.sig, base_generics)
                    for segs in mpaths:
                        check_path(f"{fq}::{tm.name}", it.mod_path, segs, mgen)
            elif it.kind == "fn":
                mpaths, mgen = _extract_fn_type_paths(it.sig, base_generics)
                for segs in mpaths:
                    check_path(fq, it.mod_path, segs, mgen)
            elif it.kind in ("const", "static"):
                ty_s = _extract_const_type(it.sig)
                for segs in _extract_type_paths_from_expr(ty_s):
                    check_path(fq, it.mod_path, segs, base_generics)
            elif it.kind == "type":
                eq_idx = it.sig.find("=")
                rhs = it.sig[eq_idx + 1 :] if eq_idx != -1 else it.sig
                for segs in _extract_type_paths_from_expr(rhs):
                    check_path(fq, it.mod_path, segs, base_generics)

            for mn, mems in sorted(capi.methods.get(path, {}).items()):
                for m in mems:
                    if not _cfg_active(m.cfg, features):
                        continue
                    mpaths, mgen = _extract_fn_type_paths(m.raw_sig, base_generics)
                    for segs in mpaths:
                        check_path(f"{fq}::{mn}", it.mod_path, segs, mgen)
            for cn, mems in sorted(capi.consts.get(path, {}).items()):
                for m in mems:
                    if not _cfg_active(m.cfg, features):
                        continue
                    ty_s = _extract_const_type(m.raw_sig)
                    for segs in _extract_type_paths_from_expr(ty_s):
                        check_path(f"{fq}::{cn}", it.mod_path, segs, base_generics)

    return errors


# ---------------------------------------------------------------------------
# CHANGELOG.md breaking-change verification
# ---------------------------------------------------------------------------


def extract_changelog_symbols(
    changelog_text: str, base_ref: str = "v0.4.0", current_ver: Optional[str] = None
) -> Set[str]:
    """Extracts backticked qualified symbols documented since `base_ref`.

    Scans `## Unreleased` and, when `current_ver` is set (and differs from
    `base_ref`), the matching `## v?<current_ver>` release section. Stops at
    `base_ref` or any other versioned release heading (`^## v?X.Y.Z`) so
    historical releases cannot mask new breaking changes.
    """
    base_ver = base_ref.lstrip("v")
    cur_ver = current_ver.lstrip("v") if current_ver else None
    lines: List[str] = []
    for line in changelog_text.splitlines():
        stripped = line.strip()
        if base_ver and re.match(r"^##\s+v?" + re.escape(base_ver) + r"\b", stripped):
            break
        m_ver = re.match(r"^##\s+v?(\d+\.\d+\.\d+)\b", stripped)
        if m_ver and (not cur_ver or m_ver.group(1) != cur_ver):
            break
        lines.append(line)
    active = "\n".join(lines)
    syms: Set[str] = set()
    for m in re.finditer(r"`([^`\n]+)`", active):
        token = m.group(1).strip()
        if "::" in token or token.startswith("zero-rs"):
            syms.add(token)
    return syms


def check_changelog(
    breaks: List[BreakItem],
    changelog_text: str,
    base_ref: str = "v0.4.0",
    current_ver: Optional[str] = None,
) -> List[str]:
    documented = extract_changelog_symbols(changelog_text, base_ref, current_ver)
    errors: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    for b in breaks:
        if b.symbol not in documented:
            key = (b.symbol, b.kind)
            if key in seen:
                continue
            seen.add(key)
            errors.append(
                f"CHANGELOG.md: unlisted breaking change [{b.kind}] `{b.symbol}` -- {b.detail}\n"
                f"  Fix: document `{b.symbol}` under `## Unreleased` in CHANGELOG.md."
            )
    return errors


# ---------------------------------------------------------------------------
# Self-test suite (negative + positive verification)
# ---------------------------------------------------------------------------


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="api-check-selftest-") as tmp:
        os.makedirs(os.path.join(tmp, "crates", "alpha", "src"))
        with open(os.path.join(tmp, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[workspace]\nmembers = ["crates/*"]\n')
        with open(os.path.join(tmp, "crates", "alpha", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "zero-rs-alpha"\nversion = "0.2.0"\nedition = "2024"\n')

        v1_lib = """
mod a {
    mod b {
        #[derive(Clone, Debug, PartialEq)]
        pub struct TwoHop {
            pub v: u32,
        }
    }
    pub use b::TwoHop;
}
pub use a::TwoHop;

pub use external_crate::ExtErr;

#[non_exhaustive]
pub enum Event {
    Started,
}

pub enum Color {
    Red,
    Blue,
}

pub struct Config {
    pub limit: usize,
}

pub struct Opaque {
    pub tag: u32,
    secret: u64,
}

impl std::fmt::Display for Opaque {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.tag)
    }
}

pub trait Runner {
    fn run(&self, x: u32) -> bool;
}

impl Config {
    pub const MAX: usize = 8;
    pub fn reset(&mut self) {}
}

mod extra_impl {
    use super::Config;
    impl Config {
        pub fn from_split_mod(&self) -> usize { self.limit }
    }
}

pub fn helper(a: u32) -> u32 {
    let _msg = "line one \\
        line two";
    let _raw = r#"raw "quoted" text"#;
    a
}
"""
        with open(os.path.join(tmp, "crates", "alpha", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(v1_lib)

        old_ws = load_workspace(WorktreeProvider(tmp))
        # Verify 2-hop transitive pub use and split impl block resolution
        assert ("TwoHop",) in old_ws["zero-rs-alpha"].exported, old_ws["zero-rs-alpha"].exported.keys()
        assert ("ExtErr",) in old_ws["zero-rs-alpha"].ext_reexports
        assert "from_split_mod" in old_ws["zero-rs-alpha"].methods[("Config",)]
        assert "MAX" in old_ws["zero-rs-alpha"].consts[("Config",)]

        # Verify JSON baseline round-trip preserves exact structure
        rt_ws = workspace_from_json_obj(workspace_to_json_obj(old_ws))
        assert workspace_to_json_obj(rt_ws) == workspace_to_json_obj(old_ws)

        # 1. Undocumented public enum must fail check_api_doc
        doc_missing_enum = """# Public API
## `zero-rs-alpha`
| Item | Kind | Decision | Notes |
|---|---|---|---|
| `TwoHop` | struct | frozen | two-hop re-export |
| `Event` | enum | non_exhaustive | open event enum |
| `Config` | struct | frozen | small config |
| `Opaque` | struct | private-constructor | has private field |
| `Runner` | trait | — | runner trait |
| `helper` | fn | — | helper fn |
"""
        errs = check_api_doc(old_ws, doc_missing_enum)
        assert any("zero-rs-alpha::Color" in e for e in errs), f"expected missing Color error, got {errs}"

        # 2. Missing #[non_exhaustive] in source must fail check_api_doc
        doc_fake_ne = doc_missing_enum + "| `Color` | enum | non_exhaustive | wrongly marked |\n"
        errs = check_api_doc(old_ws, doc_fake_ne)
        assert any("lacks `#[non_exhaustive]`" in e and "Color" in e for e in errs), errs

        # 3. Wrong private-constructor decision on all-pub struct must fail
        doc_fake_priv = """# Public API
## `zero-rs-alpha`
| Item | Kind | Decision | Notes |
|---|---|---|---|
| `TwoHop` | struct | frozen | two-hop re-export |
| `Event` | enum | non_exhaustive | open event enum |
| `Color` | enum | frozen | fixed colors |
| `Config` | struct | private-constructor | wrongly marked |
| `Opaque` | struct | private-constructor | has private field |
| `Runner` | trait | — | runner trait |
| `helper` | fn | — | helper fn |
"""
        errs = check_api_doc(old_ws, doc_fake_priv)
        assert any("has no private fields" in e and "Config" in e for e in errs), errs

        # 4. Stale summary metric must fail
        doc_bad_sum = "## Summary\n| Metric | Count |\n|---|---:|\n| Published crates | 99 |\n" + doc_fake_priv.replace(
            "| `Config` | struct | private-constructor | wrongly marked |",
            "| `Config` | struct | frozen | fixed config |",
        )
        errs = check_api_doc(old_ws, doc_bad_sum)
        assert any("summary metric" in e for e in errs), errs

        # 5. Valid docs/API.md passes cleanly
        doc_valid = doc_fake_priv.replace(
            "| `Config` | struct | private-constructor | wrongly marked |",
            "| `Config` | struct | frozen | fixed config |",
        )
        errs = check_api_doc(old_ws, doc_valid)
        assert not errs, f"expected valid doc to pass, got {errs}"

        # 6. Introduce breaking changes (removed variant, added field + non_exhaustive,
        #    changed trait method, cfg-gated method, changed inherent const, replaced re-export,
        #    removed split-impl method, removed fn)
        v2_lib = """
mod a {
    mod b {
        #[derive(Debug)]
        pub struct TwoHop {
            pub v: u32,
        }

        impl PartialEq for TwoHop {
            fn eq(&self, other: &Self) -> bool {
                self.v == other.v
            }
        }
    }
    pub use b::TwoHop;
}

pub use a::TwoHop;

pub enum ExtErr { Local }

#[non_exhaustive]
pub enum Event {
    Started,
    Stopped,
}

pub enum Color {
    Red,
}

#[non_exhaustive]
pub struct Config {
    pub limit: usize,
    pub extra: u64,
}

pub struct Opaque<T> {
    pub tag: u32,
    secret: T,
}

pub unsafe trait Runner: Send {
    fn run(&self, x: u64) -> bool;
}

impl Config {
    pub const MAX: usize = 16;
    #[cfg(any(test, feature = "testing"))]
    pub fn reset(&mut self) {}
}
"""
        with open(os.path.join(tmp, "crates", "alpha", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(v2_lib)

        new_ws = load_workspace(WorktreeProvider(tmp))
        breaks = compare_apis(rt_ws, new_ws)
        sym_kinds = {(b.symbol, b.kind) for b in breaks}
        assert ("zero-rs-alpha::TwoHop", "removed-derive") in sym_kinds, sym_kinds
        twohop_derive_breaks = [
            b for b in breaks if b.symbol == "zero-rs-alpha::TwoHop" and b.kind == "removed-derive"
        ]
        assert len(twohop_derive_breaks) == 1 and "Clone" in twohop_derive_breaks[0].detail, (
            twohop_derive_breaks
        )
        assert ("zero-rs-alpha::Opaque", "removed-trait-impl") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Opaque", "changed-generics") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Runner", "changed-trait-safety") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Runner", "changed-supertraits") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Color::Blue", "removed-variant") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config", "added-field-constructible") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config", "added-non-exhaustive") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Runner::run", "changed-trait-method") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config::reset", "added-cfg-gate") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config::from_split_mod", "removed-method") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config::MAX", "changed-impl-const") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::ExtErr", "replaced-reexport") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::helper", "removed-item") in sym_kinds, sym_kinds
        assert not any(b.symbol.startswith("zero-rs-alpha::Event") for b in breaks), sym_kinds

        cl_errs = check_changelog(breaks, "# Changelog\n\n## Unreleased\n\n- Nothing listed.\n")
        assert len(cl_errs) >= 8, f"expected >=8 changelog errors, got {cl_errs}"

        cl_ok = (
            "# Changelog\n\n## Unreleased\n\n"
            "- Updated `zero-rs-alpha::TwoHop`, `zero-rs-alpha::Opaque`, `zero-rs-alpha::Runner`, "
            "`zero-rs-alpha::Color::Blue`, `zero-rs-alpha::Config`, "
            "`zero-rs-alpha::Runner::run`, `zero-rs-alpha::Config::reset`, "
            "`zero-rs-alpha::Config::from_split_mod`, `zero-rs-alpha::Config::MAX`, "
            "`zero-rs-alpha::ExtErr`, and `zero-rs-alpha::helper`.\n"
        )
        assert not check_changelog(breaks, cl_ok)

        # 7. A `frozen` enum in docs/API.md that gained variants since `base_ws` must fail check_api_doc
        v3_lib = v1_lib.replace(
            "pub enum Color {\n    Red,\n    Blue,\n}",
            "pub enum Color {\n    Red,\n    Blue,\n    Green,\n}",
        )
        with open(os.path.join(tmp, "crates", "alpha", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(v3_lib)
        grew_ws = load_workspace(WorktreeProvider(tmp))
        frozen_grew_errs = check_api_doc(grew_ws, doc_valid, base_ws=rt_ws)
        assert any(
            "Color" in e and "gained variant(s)" in e and "frozen" in e for e in frozen_grew_errs
        ), f"expected frozen-enum-gained-variant error, got {frozen_grew_errs}"

        # TOML fallback must not let `[[bin]]` / array-of-tables headers overwrite `[package]`.
        toml_fb = _parse_toml_fallback(
            '[package]\nname = "zero-rs-client"\nversion = "0.2.0"\n\n'
            '[[bin]]\nname = "zr-ctl"\npath = "src/bin/zr_ctl.rs"\n'
        )
        assert toml_fb == {"package": {"name": "zero-rs-client"}}, toml_fb

    # Facade reachability self-tests (positive + negative)
    with tempfile.TemporaryDirectory(prefix="api-check-facade-") as ftmp:
        for rel in ("crates/dep/src", "crates/mid/src", "crates/facade/src"):
            os.makedirs(os.path.join(ftmp, rel))
        with open(os.path.join(ftmp, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write(
                '[workspace]\nmembers = ["crates/*"]\n\n'
                "[workspace.dependencies]\n"
                'zr-dep = { package = "zero-rs-dep", path = "crates/dep" }\n'
                'zr-mid = { package = "zero-rs-mid", path = "crates/mid" }\n'
                'bytes = "1"\n'
            )
        with open(os.path.join(ftmp, "crates/dep/Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "zero-rs-dep"\nversion = "0.1.0"\n')
        with open(os.path.join(ftmp, "crates/mid/Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "zero-rs-mid"\nversion = "0.1.0"\n')
        with open(os.path.join(ftmp, "crates/facade/Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "zero-rs"\nversion = "0.1.0"\n')
        with open(os.path.join(ftmp, "crates/dep/src/lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                "pub struct DepType;\n"
                "#[doc(hidden)]\n"
                "pub trait HiddenTrait {}\n"
                "#[cfg(not(all(test, loom)))]\n"
                "pub struct PoolType;\n"
            )
        with open(os.path.join(ftmp, "crates/mid/src/lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                "mod inner { pub struct HiddenField; }\n"
                "pub struct Holder { pub inner_val: HiddenField }\n"
                "pub fn use_dep(_: zr_dep::DepType, _: zr_dep::PoolType, _: bytes::Bytes) {}\n"
                "pub fn use_hidden(_: &dyn zr_dep::HiddenTrait) {}\n"
            )
        with open(os.path.join(ftmp, "crates/facade/src/lib.rs"), "w", encoding="utf-8") as f:
            f.write("pub mod mid { pub use zr_mid::*; }\n")
        fprov = WorktreeProvider(ftmp)
        fws = load_workspace(fprov)
        ferrs = check_facade_reachability(fws, fprov, targets=[("zero-rs-mid", set())])
        assert any("DepType" in e for e in ferrs), ferrs
        assert any("bytes::Bytes" in e for e in ferrs), ferrs
        assert any("HiddenField" in e for e in ferrs), ferrs

        # Once facade re-exports `zr_dep::*`, `bytes`, and `mid` re-exports `HiddenField`, it passes.
        with open(os.path.join(ftmp, "crates/mid/src/lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                "mod inner { pub struct HiddenField; }\n"
                "pub use inner::HiddenField;\n"
                "pub struct Holder { pub inner_val: HiddenField }\n"
                "pub fn use_dep(_: zr_dep::DepType, _: zr_dep::PoolType, _: bytes::Bytes) {}\n"
                "pub fn use_hidden(_: &dyn zr_dep::HiddenTrait) {}\n"
            )
        with open(os.path.join(ftmp, "crates/facade/src/lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                "pub mod mid { pub use zr_mid::*; }\n"
                "pub mod dep { pub use zr_dep::*; }\n"
                "pub use bytes;\n"
            )
        fws_ok = load_workspace(fprov)
        ferrs_ok = check_facade_reachability(fws_ok, fprov, targets=[("zero-rs-mid", set())])
        assert not ferrs_ok, f"expected facade reachability to pass, got {ferrs_ok}"

    print("api-check: self-test passed (17 negative/edge checks + 6 positive checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def git_ref_available(root: str, ref: str) -> bool:
    if not os.path.exists(os.path.join(root, ".git")):
        return False
    res = subprocess.run(
        ["git", "-C", root, "rev-parse", "--verify", f"{ref}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Check zero-rs public API inventory and compatibility.")
    ap.add_argument("--root", default=None, help="Workspace root (defaults to repo root)")
    ap.add_argument("--base-ref", default="v0.4.0", help="Baseline git ref for compatibility check")
    ap.add_argument(
        "--baseline",
        default=None,
        help=f"Checked-in JSON baseline file (defaults to {DEFAULT_BASELINE_REL})",
    )
    ap.add_argument(
        "--baseline-only",
        action="store_true",
        help="Use only the checked-in baseline JSON without consulting git",
    )
    ap.add_argument(
        "--write-baseline",
        default=None,
        help="Write the public API snapshot of --base-ref to this JSON path and exit",
    )
    ap.add_argument("--check", action="store_true", help="Run full docs/API.md + CHANGELOG.md checks (default)")
    ap.add_argument("--self-test", action="store_true", help="Run built-in negative and positive self-tests")
    ap.add_argument("--dump-breaks", action="store_true", help="Print all breaking changes since baseline")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    root = os.path.abspath(args.root or os.path.join(os.path.dirname(__file__), ".."))
    baseline_path = (
        os.path.abspath(args.baseline)
        if args.baseline
        else os.path.join(root, DEFAULT_BASELINE_REL)
    )

    if args.write_baseline:
        if not git_ref_available(root, args.base_ref):
            print(
                f"error: git ref `{args.base_ref}` is required to write baseline snapshot",
                file=sys.stderr,
            )
            return 1
        git_ws = load_workspace(GitRefProvider(root, args.base_ref))
        obj = workspace_to_json_obj(git_ws)
        out_p = os.path.abspath(args.write_baseline)
        os.makedirs(os.path.dirname(out_p), exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"api-check: wrote baseline `{args.base_ref}` ({len(git_ws)} crates) to {args.write_baseline}")
        return 0

    head_ws = load_workspace(WorktreeProvider(root))

    # Load baseline (prefer checked-in JSON; cross-verify against git tag when present)
    errors: List[str] = []
    base_ws: Optional[Dict[str, CrateApi]] = None
    baseline_src = os.path.relpath(baseline_path, root)

    if os.path.isfile(baseline_path):
        with open(baseline_path, "r", encoding="utf-8") as f:
            json_obj = json.load(f)
        base_ws = workspace_from_json_obj(json_obj)
        if not args.baseline_only and git_ref_available(root, args.base_ref):
            git_ws = load_workspace(GitRefProvider(root, args.base_ref))
            if workspace_to_json_obj(git_ws) != json_obj:
                errors.append(
                    f"{baseline_src}: checked-in baseline differs from git ref `{args.base_ref}`\n"
                    f"  Fix: regenerate with `python3 -B scripts/api-check.py --write-baseline "
                    f"{baseline_src} --base-ref {args.base_ref}`."
                )
    elif not args.baseline_only and git_ref_available(root, args.base_ref):
        base_ws = load_workspace(GitRefProvider(root, args.base_ref))
        baseline_src = args.base_ref
    else:
        print(
            f"error: baseline `{baseline_src}` not found and git ref `{args.base_ref}` is unavailable",
            file=sys.stderr,
        )
        return 1

    breaks = compare_apis(base_ws, head_ws)

    if args.dump_breaks:
        for b in breaks:
            print(f"[{b.kind:28s}] {b.symbol} -- {b.detail}")
        print(f"Total breaking changes vs {args.base_ref}: {len(breaks)}")
        return 0

    api_doc_path = os.path.join(root, "docs", "API.md")
    changelog_path = os.path.join(root, "CHANGELOG.md")

    if not os.path.isfile(api_doc_path):
        errors.append("docs/API.md: file is missing")
    else:
        with open(api_doc_path, "r", encoding="utf-8") as f:
            errors.extend(check_api_doc(head_ws, f.read(), base_ws=base_ws))

    errors.extend(check_facade_reachability(head_ws, WorktreeProvider(root)))

    if not os.path.isfile(changelog_path):
        errors.append("CHANGELOG.md: file is missing")
    else:
        ws_ver: Optional[str] = None
        root_toml = os.path.join(root, "Cargo.toml")
        if os.path.isfile(root_toml):
            with open(root_toml, "r", encoding="utf-8") as rf:
                m_ws = re.search(
                    r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', rf.read()
                )
                if m_ws:
                    ws_ver = m_ws.group(1)
        with open(changelog_path, "r", encoding="utf-8") as f:
            errors.extend(check_changelog(breaks, f.read(), args.base_ref, ws_ver))

    if errors:
        for err in errors[:80]:
            print(f"error: {err}", file=sys.stderr)
        if len(errors) > 80:
            print(f"error: ... and {len(errors) - 80} more API check errors", file=sys.stderr)
        return 1

    counts = compute_summary_counts(head_ws)
    unique_breaks = len({b.symbol for b in breaks})
    print(
        f"api-check: ok ({counts['Published crates']} published crates, "
        f"{counts['Externally visible public items']} public items, "
        f"{counts['Public `enum` types']} enums, "
        f"{counts['Public `struct` types with public fields']} pub-field structs, "
        f"{counts['Total `#[non_exhaustive]`']} #[non_exhaustive], "
        f"{len(breaks)} breaking changes across {unique_breaks} symbols vs {args.base_ref} "
        f"[baseline: {baseline_src}] verified in CHANGELOG.md)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
