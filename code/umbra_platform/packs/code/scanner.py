"""Built-in, language-agnostic change scanner for the code pack
(PREREG-PLATFORM-P4). Executes the frozen catalogue (content.py) on one
change. Treats files as text: no per-language parser.

A change (generic JSON, any VCS):
  {"id", "repo", "author", "time": ISO-8601, "forced": bool,
   "files": [{"path", "status": "added"|"modified"|"deleted"|"renamed",
              "binary": bool, "added": [line, ...], "removed": [line, ...]}]}

Language profiles (profiles/*.json, selected per repository in config)
supply dangerous-call token lists by file extension or shebang. A file in
a language with no selected profile still gets every agnostic signal
(secrets, config weakening, supply chain, obfuscation, behaviour).
"""
from __future__ import annotations

import json
import math
import posixpath
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

from . import content as C

SCANNER_VERSION = "code-scanner-1.0.0"
PROFILE_DIR = Path(__file__).with_name("profiles")
_FLAGS = {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}


def _flags(names) -> int:
    f = 0
    for n in names or ():
        f |= _FLAGS.get(n, 0)
    return f


@lru_cache(maxsize=None)
def _rx(pattern: str, flags: int = 0):
    return re.compile(pattern, flags)


def entropy(t: str) -> float:
    if not t:
        return 0.0
    c, n = Counter(t), len(t)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def load_profiles(languages=None, extra_dir: Path | None = None) -> dict:
    """language -> profile dict. languages None = every profile shipped."""
    out = {}
    for d in [PROFILE_DIR] + ([Path(extra_dir)] if extra_dir else []):
        for p in sorted(d.glob("*.json")):
            prof = json.loads(p.read_text(encoding="utf-8"))
            out[prof["language"]] = prof
    if languages is not None:
        out = {k: v for k, v in out.items() if k in set(languages)}
    return out


def profiles_sha256(profiles: dict) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(profiles, sort_keys=True).encode()).hexdigest()


def language_of(path: str, first_line: str, profiles: dict) -> str | None:
    ext = posixpath.splitext(path.lower())[1]
    for lang in sorted(profiles):
        if ext and ext in [e.lower() for e in profiles[lang].get("extensions", [])]:
            return lang
    if first_line.startswith("#!"):
        for lang in sorted(profiles):
            if any(s in first_line for s in profiles[lang].get("shebangs", [])):
                return lang
    return None


_KV_LINE = [
    re.compile(r'^\s*-?\s*"?([A-Za-z_][\w.\-]*)"?\s*:\s*(.*?)\s*(?:\s#.*)?$'),                     # yaml / json
    re.compile(r'^\s*(?:export\s+)?([A-Za-z_][\w.\-]*)\s*=\s*"?([^"#;]*?)"?\s*;?\s*(#.*)?$'),   # ini / toml / env / hcl
    re.compile(r"^\s*<([A-Za-z_][\w.\-]*)>\s*([^<]*)\s*</\1>\s*$"),                             # xml element
]


def norm_key(k: str) -> str:
    k = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", k)
    k = re.sub(r"[\s\-]+|__+", "_", k)
    return k.lower().strip("._")


def kv_pairs(line: str):
    for rx in _KV_LINE:
        m = rx.match(line)
        if m and m.group(1):
            v = m.group(2).strip().rstrip(",").strip()
            v = v.strip("[]{}").strip().strip("'\"")       # one-line lists and quoted values
            return norm_key(m.group(1)), v
    return None


def _fires_line(m: dict, flags: int, line: str, path: str) -> bool:
    if "path_exclude_regex" in m and _rx(m["path_exclude_regex"], flags).search(path):
        return False
    for mo in _rx(m["regex"], flags).finditer(line):
        if "allowlist_regex" in m and _rx(m["allowlist_regex"], re.I).search(mo.group(0)):
            continue
        if "min_entropy" in m and entropy(mo.group(m.get("entropy_group", 0)) or "") < m["min_entropy"]:
            continue
        if re.search(C.PLACEHOLDER_ALLOWLIST_RE, mo.group(0), re.I):
            continue
        return True
    return False


def scan_change(change: dict, profiles: dict) -> list:
    """-> [{"signal": id, "family", "path", "line": text[:200]}] (one per
    signal per file at most; deterministic order)."""
    hits = []
    seen = set()

    def hit(sig, path, line=""):
        k = (sig["id"], path)
        if k not in seen:
            seen.add(k)
            hits.append({"signal": sig["id"], "family": sig["family"], "path": path, "line": line[:200]})
    files = change.get("files", [])
    test_rx = _rx(C.TEST_PATH_RE, re.I)
    gen_rx = _rx(C.GENERATED_OR_VENDORED_PATH_RE, re.I)
    for f in files:
        path = f.get("path", "")
        added = f.get("added", []) or []
        removed = f.get("removed", []) or []
        is_test, is_gen = bool(test_rx.search(path)), bool(gen_rx.search(path))
        lang = language_of(path, added[0] if added else "", profiles)
        for sig in C.SIGNALS:
            m = sig.get("match")
            if not m:
                continue
            k, fl = m["kind"], _flags(sig.get("flags"))
            if k == "line_regex":
                if sig["family"] == "SECRET" and is_test:
                    continue            # fixtures: the catalogue's documented trap
                if sig["family"] in ("OBFUSCATION", "DANGEROUS_CALL") and (is_test or is_gen):
                    continue            # REAL-CODE-2 F2: test fixtures / generated files (e.g. a
                                        # linter's own Unicode-confusable fixtures)
                for ln in added:
                    if _fires_line(m, fl, ln, path):
                        hit(sig, path, ln)
                        break
            elif k == "kv":
                if "path_regex" in m and not _rx(m["path_regex"], fl).search(path):
                    continue
                for ln in added:
                    kv = kv_pairs(ln)
                    if not kv:
                        continue
                    key, val = kv
                    if "key_exclude_regex" in m and _rx(m["key_exclude_regex"], fl).search(key):
                        continue
                    if _rx(m["key_regex"], fl).search(key) and _rx(m["value_regex"], fl).search(val):
                        hit(sig, path, ln)
                        break
            elif k == "path_line":
                if not _rx(m["path_regex"], fl).search(path):
                    continue
                if "change_type" in m and f.get("status") != m["change_type"]:
                    continue
                if "line_regex" in m:
                    lrx = _rx(m["line_regex"], re.M | (re.I if "IGNORECASE" in (sig.get("flags") or ()) else 0))
                    if any(lrx.search(ln) for ln in added):
                        hit(sig, path, next(ln for ln in added if lrx.search(ln)))
                elif f.get("status") in ("added", "modified", "renamed", "deleted"):
                    hit(sig, path)
            elif k == "pin_removed":
                # only dependency manifests and container files pin versions
                if not (_rx(C.MANIFEST_PATH_RE, re.I).search(path) or re.search(r"(?i)(^|/)(Dockerfile|Containerfile)[^/]*$", path)):
                    continue
                r = _rx(m["pinned_regex"], fl)
                if any(r.search(x) for x in removed) and not any(r.search(x) for x in added):
                    hit(sig, path, next(x for x in removed if r.search(x)))
            elif k == "line_length":
                if is_gen or _rx(m["path_exclude_regex"], fl).search(path):
                    continue
                for ln in added:
                    if len(ln) >= m["min_line_length"]:
                        hit(sig, path, ln)
                        break
            elif k == "lexicon" and lang and not is_test and not is_gen:
                calls = profiles[lang]["dangerous_calls"].get(m["category"], [])
                for ln in added:
                    if any(_rx(p).search(ln) for p in calls):
                        hit(sig, path, ln)
                        break
    # change-level rules
    paths = [f.get("path", "") for f in files]
    for sig in C.SIGNALS:
        m = sig.get("match") or {}
        k = m.get("kind")
        if k == "lockfile_pair":
            ch = set(paths)
            for p in sorted(ch):
                dn, bn = posixpath.split(p)
                if bn in C.LOCKFILE_MANIFESTS:
                    mans = C.LOCKFILE_MANIFESTS[bn]
                    if not any(posixpath.split(q)[0] == dn and (posixpath.split(q)[1] in mans or any(
                            mm.startswith("*") and q.endswith(mm[1:]) for mm in mans)) for q in ch):
                        hit(sig, p)
                        break
        elif k == "test_deletion":
            added_names = {posixpath.basename(f["path"]) for f in files if f.get("status") == "added"}
            dels = [f["path"] for f in files if f.get("status") == "deleted" and test_rx.search(f["path"])
                    and posixpath.basename(f["path"]) not in added_names]
            mods = [f["path"] for f in files if f.get("status") == "modified" and not test_rx.search(f["path"])]
            if dels and mods:
                hit(sig, dels[0])
    hits.sort(key=lambda h: (h["family"], h["signal"], h["path"]))
    return hits
