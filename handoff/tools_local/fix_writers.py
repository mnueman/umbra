"""Make every write_text / open(..., 'w') in my edit scripts write LF."""
import re, sys, pathlib
n_files = n_sub = 0
for p in map(pathlib.Path, sys.argv[1:]):
    s = p.read_text(encoding="utf-8")
    t = re.sub(r'\.write_text\(([^()]*(?:\([^()]*\)[^()]*)*), encoding="utf-8"\)',
               r'.write_text(\1, encoding="utf-8", newline="\n")', s)
    t = re.sub(r"open\(([^()]*), 'w', encoding='utf-8'\)", r"open(\1, 'w', encoding='utf-8', newline='\n')", t)
    if t != s:
        n_files += 1; n_sub += (t.count('newline="\n"') + t.count("newline='\n'"))
        open(p, "w", encoding="utf-8", newline="\n").write(t)
print("patched", n_files, "files", n_sub, "newline args")
