import json, re, sys
r = json.load(open(sys.argv[1]))
pat = re.compile(r"[A-Za-z]:[\/]|Users|/home/|/tmp/|python ?3|okori|win32|linux|darwin|\\\\")
hits = []
def walk(o, p=""):
    if isinstance(o, dict):
        for k, v in o.items(): walk(v, p + "/" + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, p + "[" + str(i) + "]")
    elif isinstance(o, str) and pat.search(o):
        hits.append((p, o[:140]))
walk(r)
print(len(hits))
for h in hits[:40]: print(h)
