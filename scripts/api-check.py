#!/usr/bin/env python3
"""Public API audit and release-compatibility checker for the zero-rs workspace.

Pure Python 3 standard-library tool (no external packages, no cargo build step):
  1. Parses every published workspace crate's module tree and re-exports from
     `src/lib.rs`, excluding `#[cfg(test)]` items and `pub(crate)`/`pub(super)`
     items, and propagating `#[doc(hidden)]` through private/hidden re-exports.
  2. Verifies `docs/API.md` lists every published crate and every externally
     visible public item, records an explicit stability decision
     (`non_exhaustive`, `private-constructor`, or `frozen`) for every public
     `enum` and every public `struct` with public fields, and confirms the
     source attributes and field visibility match each recorded decision.
  3. Compares the public API against a baseline git ref (default `v0.2.0`) and
     verifies that every breaking change since that release is explicitly listed
     in `CHANGELOG.md`.

Usage:
  scripts/api-check.py --check [--base-ref v0.2.0]
  scripts/api-check.py --self-test
  scripts/api-check.py --dump-breaks [--base-ref v0.2.0]
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple


VALID_DECISIONS = {"non_exhaustive", "private-constructor", "frozen"}
NON_FIELD_STRUCT_DECISIONS = {"opaque", "unit", "non_exhaustive"}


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
    """Normalize cosmetic differences in a Rust type string."""
    s = " ".join(s.split())
    s = s.replace(", )", ")").replace(", >", ">").replace(" ,", ",")
    # Strip crate::...:: prefixes on internal constant/type references in signatures
    s = re.sub(r"\bcrate::(?:[a-zA-Z_][a-zA-Z0-9_]*::)+", "", s)
    return s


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
    """Normalize a Rust function signature for SemVer comparison.

    Ignores parameter names, by-value `mut` bindings (including `mut self` vs
    `self`), and trailing commas, while preserving receiver form (`self`,
    `&self`, `&mut self`), qualifiers (`const`, `async`, `unsafe`), parameter
    types, return type, and `where` bounds.
    """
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
            # Handle receiver forms: self, mut self, &self, &'a self, &mut self, &'a mut self
            vals = [t.val for t in ptoks]
            if vals == ["self"] or vals == ["mut", "self"]:
                params_norm.append("self")
                continue
            if vals and vals[-1] == "self" and vals[0] == "&":
                # Preserve & vs &mut, drop lifetime name difference if any
                if "mut" in vals:
                    params_norm.append("&mut self")
                else:
                    params_norm.append("&self")
                continue
            # Regular parameter: `[mut] pat: Type` -> keep only Type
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
# AST records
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
class Item:
    crate: str
    mod_path: Tuple[str, ...]
    kind: str  # struct, enum, trait, fn, const, type, static
    name: str
    non_exhaustive: bool = False
    doc_hidden: bool = False
    cfg: Optional[str] = None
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


@dataclass
class CrateApi:
    crate_dir: str
    name: str
    # Shortest canonical exported path -> Item (owned non-doc-hidden items)
    exported: Dict[Tuple[str, ...], Item]
    # Every externally reachable non-doc-hidden path -> Item (handles multiple re-exports)
    all_paths: Dict[Tuple[str, ...], Item]
    # External crate re-exports (e.g., facade crate `zero-rs`)
    ext_reexports: List[str]
    # Inherent pub methods keyed by canonical exported path -> {method_name: [norm_sig, ...]}
    methods: Dict[Tuple[str, ...], Dict[str, List[Tuple[str, str]]]]  # (norm_sig, raw_sig)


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


def analyze_attrs(attrs: List[str]) -> Tuple[bool, bool, bool, Optional[str], Optional[str]]:
    """Returns (is_cfg_test, is_non_exhaustive, is_doc_hidden, cfg_str, path_attr)."""
    is_test = False
    non_ex = False
    doc_hidden = False
    cfgs: List[str] = []
    path_attr: Optional[str] = None
    for a in attrs:
        compact = a.replace(" ", "")
        if compact == "non_exhaustive":
            non_ex = True
        elif compact == "doc(hidden)" or "doc(hidden" in compact:
            doc_hidden = True
        elif compact.startswith("cfg(") and compact.endswith(")"):
            inner = compact[4:-1]
            has_test = bool(re.search(r"(?<![A-Za-z0-9_])test(?![A-Za-z0-9_])", inner))
            has_not_test = bool(re.search(r"not\(test\)", inner))
            if inner == "test" or (has_test and not has_not_test and not inner.startswith("any(")):
                is_test = True
            elif inner != "not(test)":
                cfgs.append(a)
        elif compact.startswith("path="):
            m = re.search(r'"([^"]+)"', a)
            if m:
                path_attr = m.group(1)
    return is_test, non_ex, doc_hidden, ("; ".join(cfgs) if cfgs else None), path_attr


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
        is_test, _, doc_hidden, cfg, _ = analyze_attrs(attrs)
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
                    StructField(str(idx), normalize_type_str(toks_to_str(toks[t_start:i])), vis == "pub", doc_hidden, cfg)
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
                    StructField(fname, normalize_type_str(toks_to_str(toks[t_start:i])), vis == "pub", doc_hidden, cfg)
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
        is_test, non_ex, _, cfg, _ = analyze_attrs(attrs)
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
        is_test, _, _, _, _ = analyze_attrs(attrs)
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


def parse_module_tokens(
    crate: str, mod_path: Tuple[str, ...], file_rel: str, toks: List[Tok], start: int, end: int
) -> ParsedMod:
    pm = ParsedMod(path=mod_path, file_rel=file_rel)
    i = start
    while i < end:
        i, attrs = parse_attrs(toks, i)
        if i >= end:
            break
        is_test, non_ex, doc_hidden, cfg, path_attr = analyze_attrs(attrs)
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
            i = skip_generics(toks, i)
            while i < end and toks[i].val not in ("{", "(", ";"):
                i += 1
            skind = "unit"
            fields: List[StructField] = []
            if i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                skind = "named"
                fields = parse_struct_body(toks, i + 1, close, is_tuple=False)
                i = close + 1
            elif i < end and toks[i].val == "(":
                close = find_matching(toks, i, "(", ")")
                skind = "tuple"
                fields = parse_struct_body(toks, i + 1, close, is_tuple=True)
                i = close + 1
                while i < end and toks[i].val != ";":
                    i += 1
                if i < end and toks[i].val == ";":
                    i += 1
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
                    struct_kind=skind,
                    fields=fields,
                    file_rel=file_rel,
                )
            continue

        if v == "enum" and i + 1 < end and toks[i + 1].kind == "IDENT":
            name = toks[i + 1].val
            i += 2
            i = skip_generics(toks, i)
            while i < end and toks[i].val != "{":
                i += 1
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
                    variants=variants,
                    file_rel=file_rel,
                )
            continue

        if v == "trait" or (v == "unsafe" and i + 1 < end and toks[i + 1].val == "trait"):
            if v == "unsafe":
                i += 1
            name = toks[i + 1].val if i + 1 < end else ""
            i += 2
            i = skip_generics(toks, i)
            while i < end and toks[i].val != "{":
                i += 1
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
                    trait_methods=methods,
                    trait_assoc=assocs,
                    file_rel=file_rel,
                )
            continue

        if v == "impl" or (v == "unsafe" and i + 1 < end and toks[i + 1].val == "impl"):
            if v == "unsafe":
                i += 1
            i += 1
            i = skip_generics(toks, i)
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
            for ht in hdr_toks:
                if ht.val in ("<", "(", "["):
                    depth += 1
                elif ht.val in (">", ")", "]"):
                    depth = max(0, depth - 1)
                elif ht.val == ">>":
                    depth = max(0, depth - 2)
                elif depth == 0 and ht.val == "where":
                    break
                elif depth == 0 and ht.val == "for":
                    is_trait_impl = True
                    break
                elif depth == 0 and ht.kind == "IDENT":
                    target_name = ht.val
            if i < end and toks[i].val == "{":
                close = find_matching(toks, i, "{", "}")
                if not is_trait_impl and not is_test and target_name:
                    j = i + 1
                    while j < close:
                        j, mattrs = parse_attrs(toks, j)
                        if j >= close:
                            break
                        m_test, _, m_dh, m_cfg, _ = analyze_attrs(mattrs)
                        j, mvis = parse_visibility(toks, j)
                        if j >= close:
                            break
                        if is_fn_start(toks, j, close):
                            nj, mname, msig, _ = parse_fn_sig(toks, j, close)
                            if mvis == "pub" and not m_test and mname:
                                pm.impl_methods.setdefault(target_name, []).append(
                                    (mname, msig, m_dh or doc_hidden, m_cfg or cfg)
                                )
                            j = nj
                        elif toks[j].val in ("const", "type"):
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
# Source providers (working tree and fast batched git ref)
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
        with open(os.path.join(self.root, "Cargo.toml"), "rb") as f:
            ws = tomllib.load(f)
        members = ws.get("workspace", {}).get("members", [])
        out: List[Tuple[str, str]] = []
        for m in members:
            for d in sorted(glob.glob(os.path.join(self.root, m))):
                toml_p = os.path.join(d, "Cargo.toml")
                if not os.path.isfile(toml_p):
                    continue
                with open(toml_p, "rb") as f:
                    cd = tomllib.load(f)
                pkg = cd.get("package", {})
                if pkg.get("publish", True) is False:
                    continue
                rel_d = os.path.relpath(d, self.root)
                if os.path.isfile(os.path.join(d, "src", "lib.rs")):
                    out.append((rel_d, pkg["name"]))
        return sorted(out, key=lambda x: x[1])


class GitRefProvider(SourceProvider):
    """Reads files from a git ref using a single `git cat-file --batch` pass."""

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
        # Preload Cargo.toml and all .rs files under published crate directories in one batch
        wanted = [
            p
            for p in self.blobs
            if p == "Cargo.toml" or p.endswith("/Cargo.toml") or p.endswith(".rs")
        ]
        self._batch_load(wanted)

    def _batch_load(self, paths: List[str]) -> None:
        if not paths:
            return
        shas = [self.blobs[p] for p in paths]
        with subprocess.Popen(
            ["git", "-C", self.root, "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(("\n".join(shas) + "\n").encode("ascii"))
            proc.stdin.close()
            for path in paths:
                hdr = proc.stdout.readline()
                if not hdr:
                    break
                fields = hdr.decode("ascii", errors="replace").strip().split()
                if len(fields) >= 3 and fields[1] == "blob":
                    size = int(fields[2])
                    data = proc.stdout.read(size)
                    proc.stdout.read(1)  # trailing newline
                    self._cache[path] = data.decode("utf-8", errors="replace")
            proc.wait()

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
        ws = tomllib.loads(ws_txt)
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
            cd = tomllib.loads(self.read_file(f) or "")
            pkg = cd.get("package", {})
            if pkg.get("publish", True) is False:
                continue
            if f"{d}/src/lib.rs" in self.blobs:
                out.append((d, pkg["name"]))
        return sorted(out, key=lambda x: x[1])


# ---------------------------------------------------------------------------
# Crate loading & reachability resolution
# ---------------------------------------------------------------------------


def load_crate(prov: SourceProvider, crate_dir: str, crate_name: str) -> CrateApi:
    mods: Dict[Tuple[str, ...], ParsedMod] = {}

    def load_mod(mod_path: Tuple[str, ...], file_rel: str, inline: Optional[ParsedMod] = None) -> None:
        if inline is not None:
            pm = inline
        else:
            txt = prov.read_file(file_rel)
            if txt is None:
                return
            toks = tokenize(txt)
            pm = parse_module_tokens(crate_name, mod_path, file_rel, toks, 0, len(toks))
        mods[mod_path] = pm
        base_dir = os.path.dirname(file_rel)
        is_mod_root = os.path.basename(file_rel) in ("lib.rs", "mod.rs")
        sub_dir = (
            base_dir
            if is_mod_root
            else os.path.join(base_dir, os.path.splitext(os.path.basename(file_rel))[0])
        )
        for sm in list(pm.pub_mods.keys()) + list(pm.priv_mods.keys()):
            sub_path = mod_path + (sm,)
            if sm in pm.inline_mods:
                load_mod(sub_path, file_rel, inline=pm.inline_mods[sm])
                continue
            if sm in pm.mod_paths:
                cand = os.path.normpath(os.path.join(base_dir, pm.mod_paths[sm])).replace("\\", "/")
                load_mod(sub_path, cand)
                continue
            c1 = f"{sub_dir}/{sm}.rs"
            c2 = f"{sub_dir}/{sm}/mod.rs"
            if prov.read_file(c1) is not None:
                load_mod(sub_path, c1)
            elif prov.read_file(c2) is not None:
                load_mod(sub_path, c2)

    load_mod((), f"{crate_dir}/src/lib.rs")

    # Track visible (non-doc-hidden) export paths per owned definition
    visible_defs: Dict[Tuple[Tuple[str, ...], str], Tuple[Item, Set[Tuple[str, ...]]]] = {}
    ext_reexports: Set[str] = set()
    visited: Set[Tuple[Tuple[str, ...], Tuple[str, ...], bool]] = set()

    def resolve_path(from_mod: Tuple[str, ...], segs: List[str]) -> Optional[Tuple[str, ...]]:
        if not segs:
            return None
        if segs[0] == "crate":
            return tuple(segs[1:])
        if segs[0] == "self":
            return from_mod + tuple(segs[1:])
        if segs[0] == "super":
            up = list(from_mod)
            idx = 0
            while idx < len(segs) and segs[idx] == "super":
                if up:
                    up.pop()
                idx += 1
            return tuple(up) + tuple(segs[idx:])
        cand = from_mod + tuple(segs)
        if cand in mods or (cand[:-1] in mods and cand[-1] in mods[cand[:-1]].items):
            return cand
        cand2 = tuple(segs)
        if cand2 in mods or (cand2[:-1] in mods and cand2[-1] in mods[cand2[:-1]].items):
            return cand2
        return None

    def mark_item(it: Item, export_path: Tuple[str, ...], hidden: bool) -> None:
        if hidden or it.doc_hidden:
            return
        key = (it.mod_path, it.name)
        if key not in visible_defs:
            visible_defs[key] = (it, set())
        visible_defs[key][1].add(export_path)

    def walk_pub_mod(mpath: Tuple[str, ...], export_prefix: Tuple[str, ...], hidden: bool) -> None:
        state = (mpath, export_prefix, hidden)
        if state in visited:
            return
        visited.add(state)
        pm = mods.get(mpath)
        if pm is None:
            return
        for name, it in pm.items.items():
            mark_item(it, export_prefix + (name,), hidden or it.doc_hidden)
        for sm, (_, dh) in pm.pub_mods.items():
            walk_pub_mod(mpath + (sm,), export_prefix + (sm,), hidden or dh)
        for segs, alias, _, dh in pm.pub_uses:
            target = resolve_path(mpath, segs)
            if target is None:
                if not (hidden or dh):
                    suffix = f"::*" if alias == "*" else (f" as {alias}" if alias else "")
                    ext_reexports.add("::".join(segs) + suffix)
                continue
            if alias == "*":
                if target in mods:
                    tmod = mods[target]
                    for tname, tit in tmod.items.items():
                        mark_item(tit, export_prefix + (tname,), hidden or dh or tit.doc_hidden)
                    for tsm, (_, tdh) in tmod.pub_mods.items():
                        walk_pub_mod(target + (tsm,), export_prefix + (tsm,), hidden or dh or tdh)
            else:
                exp_name = alias if alias else target[-1]
                if target in mods:
                    walk_pub_mod(target, export_prefix + (exp_name,), hidden or dh)
                elif target[:-1] in mods and target[-1] in mods[target[:-1]].items:
                    tit = mods[target[:-1]].items[target[-1]]
                    mark_item(tit, export_prefix + (exp_name,), hidden or dh or tit.doc_hidden)

    walk_pub_mod((), (), False)

    exported: Dict[Tuple[str, ...], Item] = {}
    all_paths: Dict[Tuple[str, ...], Item] = {}
    for (_, _), (it, paths) in visible_defs.items():
        best = min(paths, key=lambda p: (len(p), p))
        exported[best] = it
        for p in paths:
            all_paths[p] = it

    # Collect inherent non-doc-hidden pub fn methods per type name in this crate
    methods_by_type: Dict[Tuple[Tuple[str, ...], str], Dict[str, List[Tuple[str, str]]]] = {}
    # Also map simple name fallback when impl block is in a submodule of the same crate
    methods_by_name: Dict[str, Dict[str, List[Tuple[str, str]]]] = {}
    for mp, pm in mods.items():
        for tname, mlist in pm.impl_methods.items():
            for mname, msig, mdh, _ in mlist:
                if mdh:
                    continue
                entry = (normalize_fn_sig(msig), msig)
                methods_by_type.setdefault((mp, tname), {}).setdefault(mname, []).append(entry)
                methods_by_name.setdefault(tname, {}).setdefault(mname, []).append(entry)

    methods: Dict[Tuple[str, ...], Dict[str, List[Tuple[str, str]]]] = {}
    for p, it in exported.items():
        if it.kind not in ("struct", "enum"):
            continue
        found = methods_by_type.get((it.mod_path, it.name)) or methods_by_name.get(it.name)
        if found:
            methods[p] = found

    return CrateApi(
        crate_dir=crate_dir,
        name=crate_name,
        exported=exported,
        all_paths=all_paths,
        ext_reexports=sorted(ext_reexports),
        methods=methods,
    )


def load_workspace(prov: SourceProvider) -> Dict[str, CrateApi]:
    apis: Dict[str, CrateApi] = {}
    for cdir, cname in prov.list_crates():
        apis[cname] = load_crate(prov, cdir, cname)
    return apis


# ---------------------------------------------------------------------------
# Breaking-change comparison against baseline release
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BreakItem:
    symbol: str  # Exact qualified symbol required in CHANGELOG.md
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

        for path, oit in sorted(old_c.exported.items()):
            pname = "::".join(path)
            fq = f"{cname}::{pname}"
            nit = new_c.all_paths.get(path)
            if nit is None:
                breaks.append(BreakItem(fq, "removed-item", f"removed {oit.kind} `{fq}`"))
                continue
            if nit.kind != oit.kind:
                breaks.append(
                    BreakItem(fq, "changed-kind", f"`{fq}` changed kind {oit.kind} -> {nit.kind}")
                )
                continue

            if oit.kind == "enum":
                ov = {v.name: v for v in oit.variants}
                nv = {v.name: v for v in nit.variants}
                for vn, v in ov.items():
                    if vn not in nv:
                        breaks.append(
                            BreakItem(f"{fq}::{vn}", "removed-variant", f"removed variant `{fq}::{vn}`")
                        )
                    elif nv[vn].shape != v.shape:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{vn}",
                                "changed-variant",
                                f"changed variant `{fq}::{vn}`: {v.shape} -> {nv[vn].shape}",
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
                    elif nf[fn].ty != f.ty:
                        breaks.append(
                            BreakItem(
                                f"{fq}.{fn}",
                                "changed-field-type",
                                f"changed pub field `{fq}.{fn}`: `{f.ty}` -> `{nf[fn].ty}`",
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

            # Inherent pub methods on public structs/enums
            if oit.kind in ("struct", "enum"):
                omet = old_c.methods.get(path, {})
                # Look up new methods by canonical path of `nit`
                new_canon = None
                for np, candidate in new_c.exported.items():
                    if candidate is nit:
                        new_canon = np
                        break
                nmet = new_c.methods.get(new_canon, {}) if new_canon is not None else {}
                for mn, osigs in sorted(omet.items()):
                    if mn not in nmet:
                        breaks.append(
                            BreakItem(
                                f"{fq}::{mn}",
                                "removed-method",
                                f"removed inherent method `{fq}::{mn}` (`{osigs[0][1]}`)",
                            )
                        )
                    else:
                        oset = {s[0] for s in osigs}
                        nset = {s[0] for s in nmet[mn]}
                        if oset != nset:
                            breaks.append(
                                BreakItem(
                                    f"{fq}::{mn}",
                                    "changed-method",
                                    f"changed inherent method `{fq}::{mn}`: `{osigs[0][1]}` -> `{nmet[mn][0][1]}`",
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


def parse_api_doc(text: str) -> Tuple[Set[str], Dict[Tuple[str, str], DocEntry], List[str]]:
    r"""Parses `docs/API.md` crate sections and markdown table rows.

    Expected crate headings: `## `crate-name`` (or `## crate-name`).
    Expected item table rows:
      | `path` | kind | decision | notes |
    """
    crates_seen: Set[str] = set()
    entries: Dict[Tuple[str, str], DocEntry] = {}
    errors: List[str] = []
    cur_crate: Optional[str] = None

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        m_hdr = re.match(r"^##\s+`?([a-z0-9_-]+)`?(?:\s|$)", line)
        if m_hdr:
            cname = m_hdr.group(1)
            if cname.startswith("zero-rs"):
                cur_crate = cname
                crates_seen.add(cname)
            else:
                cur_crate = None
            continue
        if cur_crate is None or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        first = cells[0]
        # Skip table header & separator rows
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

    return crates_seen, entries, errors


def check_api_doc(ws: Dict[str, CrateApi], doc_text: str) -> List[str]:
    crates_seen, entries, errors = parse_api_doc(doc_text)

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

        # Flag stale documented entries for this crate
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
# CHANGELOG.md breaking-change verification
# ---------------------------------------------------------------------------


def extract_changelog_symbols(changelog_text: str) -> Set[str]:
    """Extracts backticked qualified symbols documented in `CHANGELOG.md`.

    Only considers content before the first historical `## 0.2.0` (or earlier)
    release heading so entries from older releases cannot mask new breaks.
    """
    lines: List[str] = []
    for line in changelog_text.splitlines():
        if re.match(r"^##\s+v?0\.2\.0\b", line.strip()):
            break
        lines.append(line)
    active = "\n".join(lines)
    syms: Set[str] = set()
    for m in re.finditer(r"`([^`\n]+)`", active):
        token = m.group(1).strip()
        if "::" in token or token.startswith("zero-rs"):
            syms.add(token)
    return syms


def check_changelog(breaks: List[BreakItem], changelog_text: str) -> List[str]:
    documented = extract_changelog_symbols(changelog_text)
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
        # Build a tiny synthetic two-crate workspace in `tmp`
        os.makedirs(os.path.join(tmp, "crates", "alpha", "src"))
        with open(os.path.join(tmp, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[workspace]\nmembers = ["crates/*"]\n')
        with open(os.path.join(tmp, "crates", "alpha", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "zero-rs-alpha"\nversion = "0.2.0"\nedition = "2024"\n')

        v1_lib = """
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

pub trait Runner {
    fn run(&self, x: u32) -> bool;
}

impl Config {
    pub fn reset(&mut self) {}
}

pub fn helper(a: u32) -> u32 {
    let _msg = "line one \
        line two";
    let _raw = r#"raw "quoted" text"#;
    a
}
"""
        with open(os.path.join(tmp, "crates", "alpha", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(v1_lib)

        old_ws = load_workspace(WorktreeProvider(tmp))

        # 1. Undocumented public enum must fail check_api_doc
        doc_missing_enum = """# Public API
## `zero-rs-alpha`
| Item | Kind | Decision | Notes |
|---|---|---|---|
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
        assert any("lacks `#[non_exhaustive]`" in e and "Color" in e for e in errs), f"expected missing #[non_exhaustive], got {errs}"

        # 3. Wrong private-constructor decision on all-pub struct must fail
        doc_fake_priv = """# Public API
## `zero-rs-alpha`
| Item | Kind | Decision | Notes |
|---|---|---|---|
| `Event` | enum | non_exhaustive | open event enum |
| `Color` | enum | frozen | fixed colors |
| `Config` | struct | private-constructor | wrongly marked |
| `Opaque` | struct | private-constructor | has private field |
| `Runner` | trait | — | runner trait |
| `helper` | fn | — | helper fn |
"""
        errs = check_api_doc(old_ws, doc_fake_priv)
        assert any("has no private fields" in e and "Config" in e for e in errs), f"expected private-constructor failure, got {errs}"

        # 4. Valid docs/API.md passes cleanly
        doc_valid = doc_fake_priv.replace("| `Config` | struct | private-constructor | wrongly marked |", "| `Config` | struct | frozen | fixed config |")
        errs = check_api_doc(old_ws, doc_valid)
        assert not errs, f"expected valid doc to pass, got {errs}"

        # 5. Introduce breaking changes vs baseline and verify compare_apis + check_changelog catch all
        v2_lib = """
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

pub struct Opaque {
    pub tag: u32,
    secret: u64,
}

pub trait Runner {
    fn run(&self, x: u64) -> bool;
}

impl Config {}
"""
        with open(os.path.join(tmp, "crates", "alpha", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(v2_lib)

        new_ws = load_workspace(WorktreeProvider(tmp))
        breaks = compare_apis(old_ws, new_ws)
        sym_kinds = {(b.symbol, b.kind) for b in breaks}
        assert ("zero-rs-alpha::Color::Blue", "removed-variant") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config", "added-field-constructible") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config", "added-non-exhaustive") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Runner::run", "changed-trait-method") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::Config::reset", "removed-method") in sym_kinds, sym_kinds
        assert ("zero-rs-alpha::helper", "removed-item") in sym_kinds, sym_kinds
        # Adding variant to #[non_exhaustive] Event must NOT be a break
        assert not any(b.symbol.startswith("zero-rs-alpha::Event") for b in breaks), sym_kinds

        # Unlisted breaks fail check_changelog
        cl_errs = check_changelog(breaks, "# Changelog\n\n## Unreleased\n\n- Nothing listed.\n")
        assert len(cl_errs) >= 5, f"expected >=5 changelog errors, got {cl_errs}"

        # Listing all broken symbols makes check_changelog pass
        cl_ok = (
            "# Changelog\n\n## Unreleased\n\n"
            "- Removed `zero-rs-alpha::Color::Blue`, `zero-rs-alpha::Config::reset`, and `zero-rs-alpha::helper`.\n"
            "- Updated `zero-rs-alpha::Config` and `zero-rs-alpha::Runner::run`.\n"
        )
        cl_errs2 = check_changelog(breaks, cl_ok)
        assert not cl_errs2, f"expected documented changelog to pass, got {cl_errs2}"

    print("api-check: self-test passed (5 negative checks + 2 positive checks)")
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Check zero-rs public API inventory and compatibility.")
    ap.add_argument("--root", default=None, help="Workspace root (defaults to repo root)")
    ap.add_argument("--base-ref", default="v0.2.0", help="Baseline git ref for compatibility check")
    ap.add_argument("--check", action="store_true", help="Run full docs/API.md + CHANGELOG.md checks (default)")
    ap.add_argument("--self-test", action="store_true", help="Run built-in negative and positive self-tests")
    ap.add_argument("--dump-breaks", action="store_true", help="Print all breaking changes since --base-ref")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    root = os.path.abspath(args.root or os.path.join(os.path.dirname(__file__), ".."))
    head_ws = load_workspace(WorktreeProvider(root))

    # Load baseline release ref
    try:
        subprocess.check_output(
            ["git", "-C", root, "rev-parse", "--verify", f"{args.base_ref}^{{commit}}"],
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        print(
            f"error: baseline git ref `{args.base_ref}` not found in {root} "
            f"(fetch tags with `git fetch --tags` in shallow clones): "
            f"{exc.stderr.decode('utf-8', errors='replace').strip()}",
            file=sys.stderr,
        )
        return 1

    base_ws = load_workspace(GitRefProvider(root, args.base_ref))
    breaks = compare_apis(base_ws, head_ws)

    if args.dump_breaks:
        for b in breaks:
            print(f"[{b.kind:28s}] {b.symbol} -- {b.detail}")
        print(f"Total breaking changes vs {args.base_ref}: {len(breaks)}")
        return 0

    api_doc_path = os.path.join(root, "docs", "API.md")
    changelog_path = os.path.join(root, "CHANGELOG.md")
    errors: List[str] = []

    if not os.path.isfile(api_doc_path):
        errors.append("docs/API.md: file is missing")
    else:
        with open(api_doc_path, "r", encoding="utf-8") as f:
            errors.extend(check_api_doc(head_ws, f.read()))

    if not os.path.isfile(changelog_path):
        errors.append("CHANGELOG.md: file is missing")
    else:
        with open(changelog_path, "r", encoding="utf-8") as f:
            errors.extend(check_changelog(breaks, f.read()))

    if errors:
        for err in errors[:80]:
            print(f"error: {err}", file=sys.stderr)
        if len(errors) > 80:
            print(f"error: ... and {len(errors) - 80} more API check errors", file=sys.stderr)
        return 1

    total_items = sum(len(c.exported) for c in head_ws.values())
    total_enums = sum(1 for c in head_ws.values() for it in c.exported.values() if it.kind == "enum")
    total_pstructs = sum(1 for c in head_ws.values() for it in c.exported.values() if it.has_pub_fields())
    total_ne = sum(1 for c in head_ws.values() for it in c.exported.values() if it.non_exhaustive)
    unique_breaks = len({b.symbol for b in breaks})
    print(
        f"api-check: ok ({len(head_ws)} published crates, {total_items} public items, "
        f"{total_enums} enums, {total_pstructs} pub-field structs, {total_ne} #[non_exhaustive], "
        f"{len(breaks)} breaking changes across {unique_breaks} symbols vs {args.base_ref} verified in CHANGELOG.md)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
