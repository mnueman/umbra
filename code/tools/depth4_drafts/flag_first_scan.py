"""Behavioural scan for the 'X\\s.*\\sFLAG' construction: a rule that needs a
space before a flag AND consumes the only space after the command word
misses the common form where that flag comes first.

For every regex, report:
  (a) the raw source contains a `\\s...\\s` pair separated only by `.*`
      after the command anchor (static hint), and
  (b) behavioural: for each variant, build reordered forms that move each
      `-x`/`/x`/`--x` token to right after the first one or two words, and
      check whether the variant's own tactic still fires.
"""
import re
import sys

sys.path.insert(0, sys.argv[1])
import umbra_core.depth4 as D  # noqa: E402

STATIC = re.compile(r"\\s[+*]?\.\*\\s")
problems = []
for tactic, sub, vid, cmd, _tag in D.variant_rows():
    rx = next(r for v, _c, r, _t in D.TACTIC_TABLES[tactic][0][sub] if v == vid)
    toks = cmd.split()
    flagged = []
    for head in (1, 2):
        if len(toks) <= head + 1:
            continue
        for i in range(head, len(toks)):
            t = toks[i]
            if not re.match(r"^(-{1,2}|/)[A-Za-z]", t):
                continue
            # move this flag (and its value if the next token is not a flag)
            take = [t]
            if i + 1 < len(toks) and not re.match(r"^(-{1,2}|/)", toks[i + 1]) and "=" not in t \
                    and not re.match(r"^-\w{2,}\S", t):
                take.append(toks[i + 1])
            rest = toks[:i] + toks[i + len(take):]
            reordered = " ".join(rest[:head] + take + rest[head:])
            if reordered == cmd:
                continue
            if sub not in D.match_subs(tactic, reordered):
                flagged.append(reordered)
    static = bool(STATIC.search(rx))
    if flagged or static:
        problems.append((sub, vid, static, rx, flagged[:3]))

for p in problems:
    print(f"{p[0]} {p[1]} static={p[2]}\n   rx: {p[3]}")
    for f in p[4]:
        print(f"   misses: {f}")
print("rows with a hint or a miss:", len(problems))
