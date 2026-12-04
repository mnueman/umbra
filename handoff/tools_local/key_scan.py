import json, re, sys
r = json.load(open(sys.argv[1]))
pat = re.compile(r"(wall|_s$|secs|seconds|elapsed|time|duration|per_10k|perf|clock|_ms$)", re.I)
seen = {}
def walk(o, p=""):
    if isinstance(o, dict):
        for k, v in o.items():
            if pat.search(str(k)) and k not in ("score_wall_s", "score_s_per_10k_records"):
                seen.setdefault(re.sub(r"\[\d+\]", "[]", p + "/" + k), v)
            walk(v, p + "/" + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, p + "[" + str(i) + "]")
walk(r)
for k, v in list(seen.items())[:60]: print(k, "=", str(v)[:60])
