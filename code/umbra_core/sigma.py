"""P-SIGMA: run community Sigma rules on normalised events.

Umbra's own rules cover what Umbra's authors thought of. The SigmaHQ
community ruleset (DRL 1.1, attribution in sigma_rules.json and
docs/THIRD-PARTY.md) covers thousands of known-bad patterns, each tagged
with ATT&CK. This module is a small, deterministic Sigma evaluator over
Umbra's normalised OCSF events, so the rules are log-source agnostic like
everything else: a rule names Sigma fields (Image, CommandLine, ...), and
FIELD_MAP says which normalised attribute carries each one. A rule whose
fields a source never carries cannot match there (reported, not guessed).

Supported (the subset the compiled pack uses; tools/sigma_compile.py
refuses every rule outside it, and counts why):
- logsource category process_creation (class 1007, activity not "open"),
  fields through FIELD_MAP;
- logsource service auditd: one rule-view event (class RULE_VIEW_CLASS,
  view_category "auditd") per audit record, the record's own fields in
  `unmapped` (type, a0, name, exe, SYSCALL, key ...), read by name;
- selections: a map (AND across fields; ANY value unless |all) or a list
  of maps (OR); a null value means the field is absent or empty;
- modifiers: contains, startswith, endswith, all, windash, re (Python re),
  i (with re), plus plain
  values with * and ? wildcards; matching is case-insensitive except |re,
  which is case-sensitive unless |i (the Sigma specification);
- conditions: and, or, not, parentheses, "1 of X*", "all of X*",
  "1 of them", "all of them".

Code scores: a high or critical rule is a RULE (it can anchor a case); a
medium rule is evidence that needs a second family; low and
informational rules are not loaded.
"""
from __future__ import annotations

import fnmatch  # condition patterns (selection_*), not values
import json
import re
from functools import lru_cache
from pathlib import Path

SIGMA_ENGINE_VERSION = "sigma-eval-1.0.0"
PACK = Path(__file__).with_name("sigma_rules.json")

# Sigma field -> normalised event attribute (process_creation)
FIELD_MAP = {
    "Image": "process_path", "CommandLine": "cmd_line", "ParentImage": "parent_process_path",
    "ParentCommandLine": "parent_cmd_line", "OriginalFileName": "original_file_name",
    "CurrentDirectory": "current_directory", "IntegrityLevel": "integrity_level",
    "Hashes": "hashes", "Product": "file_product", "Company": "file_company",
    "Description": "file_description", "User": "user_full",
}
_FALLBACK = {"process_path": "process"}      # a source with only the binary name
RULE_VIEW_CLASS = 99     # not an OCSF class: a rule-engine view of one raw record
RAW_CATEGORIES = ("auditd",)                  # categories read from `unmapped`
MODIFIERS = {"contains", "startswith", "endswith", "all", "windash", "re", "i"}
_WINDASH = ("-", "/", "–", "—", "―")


def _event_value(e: dict, attr) -> str | None:
    if isinstance(attr, tuple):                   # ("unmapped", raw field name)
        v = (e.get("unmapped") or {}).get(attr[1])
        return None if v in (None, "") else str(v)
    v = e.get(attr)
    if v in (None, "") and attr in _FALLBACK:
        v = e.get(_FALLBACK[attr])
        # only the program NAME is known (auditd PROCTITLE without SYSCALL
        # exe): present it as "/name" so Image|endswith "/name" holds,
        # while any check on the directory still fails (it is unknown)
        if v and "/" not in str(v) and "\\" not in str(v):
            v = "/" + str(v)
    return None if v in (None, "") else str(v)


@lru_cache(maxsize=65536)
def _plain(v: str) -> tuple:
    """Sigma string value -> (literal, None) when it has no wildcard, else
    (None, regex body). Escapes per the Sigma specification: backslash
    escapes *, ? and backslash itself ("\\\\\\\\" in a rule is a UNC "\\\\");
    any other backslash is literal. Unescaped * and ? are wildcards."""
    lit, rx, wild, i = [], [], False, 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            lit.append(v[i + 1])
            rx.append(re.escape(v[i + 1]))
            i += 2
            continue
        if c in "*?":
            wild = True
            rx.append(".*" if c == "*" else ".")
        else:
            lit.append(c)
            rx.append(re.escape(c))
        i += 1
    return ("".join(lit), None) if not wild else (None, "".join(rx))


@lru_cache(maxsize=4096)
def _regex(pattern: str, icase: bool) -> re.Pattern:
    return re.compile(pattern, (re.IGNORECASE if icase else 0) | re.DOTALL)


def _expand_windash(v: str) -> list:
    """Sigma |windash: an option dash may be written as -, /, or a unicode dash."""
    out = set()
    for d in _WINDASH:
        w = (d + v[1:]) if v.startswith("-") else v
        out.add(w.replace(" -", " " + d))
    return sorted(out)


def _value_matcher(val, mods: tuple):
    """One Sigma value -> a predicate over (raw, lowered) haystack."""
    if val is None:
        return lambda raw, low: raw is None
    s = str(val)
    if "re" in mods:
        rx = _regex(s, "i" in mods)
        return lambda raw, low: raw is not None and rx.search(raw) is not None
    lit, body = _plain(s.lower())
    if body is None:
        if "contains" in mods:
            return lambda raw, low: low is not None and lit in low
        if "startswith" in mods:
            return lambda raw, low: low is not None and low.startswith(lit)
        if "endswith" in mods:
            return lambda raw, low: low is not None and low.endswith(lit)
        return lambda raw, low: low is not None and low == lit
    pre = ".*" if ("contains" in mods or "endswith" in mods) else ""
    post = ".*" if ("contains" in mods or "startswith" in mods) else ""
    rx = re.compile(pre + body + post, re.DOTALL)
    return lambda raw, low: low is not None and rx.fullmatch(low) is not None


def compile_field(field: str, mods, values: list, raw: bool = False):
    """[field, mods, values] -> (attr, predicate over (raw, low)). |all: every
    value must match; otherwise any. |windash: each value matches if any of
    its dash variants does."""
    mods = tuple(mods)
    groups = []
    for v in values:
        variants = _expand_windash(str(v)) if ("windash" in mods and v is not None) else [v]
        groups.append([_value_matcher(x, mods) for x in variants])
    if "all" in mods:
        pred = lambda raw, low: all(any(m(raw, low) for m in g) for g in groups)  # noqa: E731
    else:
        flat = [m for g in groups for m in g]
        pred = lambda raw, low: any(m(raw, low) for m in flat)  # noqa: E731
    return (("unmapped", field) if raw else FIELD_MAP[field]), pred


def compile_selection(sel, raw: bool = False) -> list:
    """list of alternatives (OR), each a list of [field, mods, values] (AND)
    -> list of lists of (attr, predicate)."""
    return [[compile_field(f, m, vs, raw) for f, m, vs in alt] for alt in sel]


def _view(e: dict, cache: dict, attr: str) -> tuple:
    if attr not in cache:
        raw = _event_value(e, attr)
        cache[attr] = (raw, None if raw is None else raw.lower())
    return cache[attr]


def _selection_match(e: dict, sel, cache: dict | None = None) -> bool:
    """sel: a compiled selection (compile_selection) or a raw one."""
    if cache is None:
        cache = {}
    if sel and sel[0] and isinstance(sel[0][0], list):
        sel = compile_selection(sel)
    return any(all(pred(*_view(e, cache, attr)) for attr, pred in alt) for alt in sel)


# ------------------------------------------------------------- conditions
_TOK = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def tokenize(cond: str) -> list:
    out, pos = [], 0
    cond = cond.strip()
    while pos < len(cond):
        m = _TOK.match(cond, pos)
        if not m:
            raise ValueError(f"bad condition near {cond[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def parse_condition(cond: str, names: list):
    """-> nested tuple AST. Raises ValueError on anything unsupported."""
    toks = tokenize(cond)
    i = 0

    def peek():
        return toks[i].lower() if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def expand(pat):
        if pat.lower() == "them":
            ns = list(names)
        else:
            ns = [n for n in names if fnmatch.fnmatchcase(n, pat)]
        if not ns:
            raise ValueError(f"no selection matches {pat!r}")
        return ns

    def atom():
        t = peek()
        if t is None:
            raise ValueError("unexpected end")
        if t == "(":
            take()
            node = expr()
            if peek() != ")":
                raise ValueError("missing )")
            take()
            return node
        if t == "not":
            take()
            return ("not", atom())
        if t in ("1", "all") and i + 1 < len(toks) and toks[i + 1].lower() == "of":
            q = take().lower()
            take()
            return ("any" if q == "1" else "all", tuple(expand(take())))
        name = take()
        if name not in names:
            raise ValueError(f"unknown selection {name!r}")
        return ("sel", name)

    def conj():
        node = atom()
        while peek() == "and":
            take()
            node = ("and", node, atom())
        return node

    def expr():
        node = conj()
        while peek() == "or":
            take()
            node = ("or", node, conj())
        return node

    ast = expr()
    if i != len(toks):
        raise ValueError(f"trailing tokens {toks[i:]}")
    return ast


def _eval(ast, e: dict, sels: dict, memo: dict, cache: dict | None = None) -> bool:
    op = ast[0]
    if op == "sel":
        k = ast[1]
        if k not in memo:
            memo[k] = _selection_match(e, sels[k], cache)
        return memo[k]
    if op == "not":
        return not _eval(ast[1], e, sels, memo, cache)
    if op == "and":
        return _eval(ast[1], e, sels, memo, cache) and _eval(ast[2], e, sels, memo, cache)
    if op == "or":
        return _eval(ast[1], e, sels, memo, cache) or _eval(ast[2], e, sels, memo, cache)
    if op == "any":
        return any(_eval(("sel", k), e, sels, memo, cache) for k in ast[1])
    if op == "all":
        return all(_eval(("sel", k), e, sels, memo, cache) for k in ast[1])
    raise ValueError(op)


# ------------------------------------------------------------------ rules
@lru_cache(maxsize=1)
def load_pack(path: str = str(PACK)) -> dict:
    """The compiled pack (tools/sigma_compile.py). Each rule's condition is
    parsed once; a rule that no longer parses is dropped and counted."""
    p = Path(path)
    if not p.exists():
        return {"rules": [], "meta": {"missing": True}, "bad": 0}
    pack = json.loads(p.read_text(encoding="utf-8"))
    rules, bad = [], 0
    for r in pack["rules"]:
        try:
            raw = r.get("category") in RAW_CATEGORIES
            r = dict(r, ast=parse_condition(r["condition"], sorted(r["selections"])),
                     compiled={k: compile_selection(v, raw) for k, v in r["selections"].items()})
        except (ValueError, re.error, KeyError):
            bad += 1
            continue
        rules.append(r)
    return {"rules": rules, "meta": pack.get("meta", {}), "bad": bad}


def rule_fields(rule: dict) -> set:
    raw = rule.get("category") in RAW_CATEGORIES
    return {("unmapped", f) if raw else FIELD_MAP[f]
            for sel in rule["selections"].values() for alt in sel for f, _m, _v in alt}


def category_of(e: dict) -> str:
    """The Sigma logsource an event can be matched against ("" for none)."""
    if e.get("class_uid") == 1007 and e.get("activity") in (None, "", "process"):
        return "process_creation"
    if e.get("class_uid") == RULE_VIEW_CLASS:
        return str(e.get("view_category", ""))
    return ""


def applies(e: dict) -> bool:
    return category_of(e) != ""


_KEY_ATTRS = tuple(sorted(set(FIELD_MAP.values()) | set(_FALLBACK.values())
                          | {"class_uid", "activity", "view_category"}))


def match_key(e: dict) -> tuple:
    """Everything a rule can read from an event: two events with the same
    key match exactly the same rules (a cache key, never an approximation)."""
    um = e.get("unmapped") or {}
    return tuple(e.get(a) for a in _KEY_ATTRS) + tuple(sorted((k, str(v)) for k, v in um.items()))


def match_event(e: dict, rules: list) -> list:
    """Rules (in pack order) that match one process-creation event."""
    cat = category_of(e)
    if not cat:
        return []
    out, cache = [], {}
    for r in rules:
        if r.get("category", "process_creation") != cat:
            continue
        if _eval(r["ast"], e, r.get("compiled") or r["selections"], {}, cache):
            out.append(r)
    return out
