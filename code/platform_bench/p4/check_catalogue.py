import math, re, runpy, sys, posixpath
from collections import Counter
P = sys.argv[1]
d = runpy.run_path(P)
src = open(P, encoding="utf-8").read()
print("counts:", {k: len(v) for k, v in d.items() if k.isupper() and isinstance(v, (list, dict))})
fam = Counter(s["family"] for s in d["SIGNALS"])
print("families:", dict(fam))
print("lexicon languages:", len(d["DANGEROUS_CALL_LEXICON"]))
print("em dash present:", "\u2014" in src, " en dash:", "\u2013" in src)
REQ = {"id","family","what","why_risky","language_agnostic_how","fields_needed","benign_twins","source"}
for s in d["SIGNALS"]:
    miss = REQ - set(s)
    if miss: print("MISSING", s["id"], miss)
ids = [s["id"] for s in d["SIGNALS"]]; assert len(ids) == len(set(ids)), "dup ids"
SIG = {s["id"]: s for s in d["SIGNALS"]}

def ent(t):
    if not t: return 0.0
    c = Counter(t); n = len(t)
    return -sum(v/n*math.log2(v/n) for v in c.values())

def C(p, fl):
    f = 0
    for x in fl: f |= getattr(re, x)
    return re.compile(p, f)

errors = []
compiled = 0
for s in d["SIGNALS"]:
    m = s.get("match")
    if not m: continue
    for k, v in m.items():
        if k.endswith("regex"):
            try: C(v, s.get("flags", [])); compiled += 1
            except re.error as e: errors.append((s["id"], k, e))
for lang, L in d["DANGEROUS_CALL_LEXICON"].items():
    for cat in ("dynamic_exec","process_spawn","unsafe_deserialize","network_egress"):
        for p in L[cat]:
            try: re.compile(p); compiled += 1
            except re.error as e: errors.append((lang, cat, p, e))
print("regexes compiled:", compiled, "errors:", errors)

def fires(s, i):
    m = s["match"]; fl = s.get("flags", []); k = m["kind"]
    def R(name): return C(m[name], fl)
    if k == "line_regex":
        if "path_exclude_regex" in m and i.get("path") and R("path_exclude_regex").search(i["path"]): return False
        for mo in R("regex").finditer(i["line"]):
            if "allowlist_regex" in m and C(m["allowlist_regex"], ["IGNORECASE"]).search(mo.group(0)): continue
            if "min_entropy" in m and ent(mo.group(m.get("entropy_group", 0)) or "") < m["min_entropy"]: continue
            return True
        return False
    if k == "kv":
        if "path_regex" in m and not R("path_regex").search(i.get("path", "")): return False
        if "key_exclude_regex" in m and R("key_exclude_regex").search(i["key"]): return False
        return bool(R("key_regex").search(i["key"]) and R("value_regex").search(i["value"]))
    if k == "path_line":
        if not R("path_regex").search(i["path"]): return False
        if "change_type" in m and i.get("change_type") != m["change_type"]: return False
        if "line_regex" in m: return bool(re.compile(m["line_regex"], re.M | (re.I if "IGNORECASE" in fl else 0)).search(i["line"]))
        return True
    if k == "lockfile_pair":
        ch = set(i["changed_paths"])
        for p in ch:
            dn, bn = posixpath.split(p)
            if bn in d["LOCKFILE_MANIFESTS"]:
                mans = d["LOCKFILE_MANIFESTS"][bn]
                if not any(posixpath.split(q)[0] == dn and (posixpath.split(q)[1] in mans or any(mm.startswith("*") and q.endswith(mm[1:]) for mm in mans)) for q in ch):
                    return True
        return False
    if k == "pin_removed":
        r = R("pinned_regex"); return bool(r.search(i["removed_line"]) and not r.search(i["added_line"]))
    if k == "line_length":
        return i["line_length"] >= m["min_line_length"] and not R("path_exclude_regex").search(i["path"])
    if k == "test_deletion":
        t = re.compile(d["TEST_PATH_RE"]); added = {posixpath.basename(p) for p in i["added_paths"]}
        dt = [p for p in i["deleted_paths"] if t.search(p) and posixpath.basename(p) not in added]
        return bool(dt) and any(not t.search(p) for p in i["modified_paths"])
    raise ValueError(k)

def lex(lang, cat, line):
    return [p for p in d["DANGEROUS_CALL_LEXICON"][lang][cat] if re.search(p, line)]

bad = []
npos = 0
for s in d["SIGNALS"]:
    if s.get("rule_style") and "positive_example" in s:
        npos += 1
        if not fires(s, s["positive_example"]): bad.append(("POSITIVE_DID_NOT_FIRE", s["id"]))
ntw = 0
for t in d["TWINS"]:
    ntw += 1
    if fires(SIG[t["signal_id"]], t["input"]): bad.append(("TWIN_FIRED", t["signal_id"], t["input"]))
for lang, cat, line in d["DANGEROUS_CALL_EXAMPLES"]:
    if not lex(lang, cat, line): bad.append(("LEX_POS_MISS", lang, cat, line))
for lang, cat, line, why in d["DANGEROUS_CALL_TWINS"]:
    h = lex(lang, cat, line)
    if h: bad.append(("LEX_TWIN_FIRED", lang, cat, line, h))
rule_ids = {s["id"] for s in d["SIGNALS"] if s.get("rule_style") and s["match"]["kind"] != "lexicon"}
no_twin = rule_ids - {t["signal_id"] for t in d["TWINS"]}
print("positives checked:", npos, " twins checked:", ntw, " lexicon examples:", len(d["DANGEROUS_CALL_EXAMPLES"]), " lexicon twins:", len(d["DANGEROUS_CALL_TWINS"]))
print("rule signals without a twin:", sorted(no_twin))
print("failures:", len(bad))
for b in bad: print("  ", b)
