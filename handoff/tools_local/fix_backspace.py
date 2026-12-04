"""Replace stray backspace bytes (a mangled regex word boundary) with the
two characters backslash + 'b' in the given files."""
import sys

BS = bytes([8])
FIXED = bytes([92, 98])   # backslash, 'b'
for path in sys.argv[1:]:
    data = open(path, "rb").read()
    n = data.count(BS)
    open(path, "wb").write(data.replace(BS, FIXED))
    print(path, "backspaces replaced:", n, "remaining:", open(path, "rb").read().count(BS))
