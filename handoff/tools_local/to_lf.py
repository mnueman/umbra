"""Normalise CRLF to LF in the given files (bytes level)."""
import sys
n = 0
for p in sys.argv[1:]:
    b = open(p, "rb").read()
    if b"\r\n" in b:
        open(p, "wb").write(b.replace(b"\r\n", b"\n")); n += 1
print("normalised", n, "files")
