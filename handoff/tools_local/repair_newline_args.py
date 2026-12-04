"""Repair newline="<real line break>" (and the single-quoted form) into the
intended two-character escape, at the byte level, then compile-check."""
import py_compile
import sys

BS_N = bytes([92, 110])                     # backslash, n
fixes = [
    (b'newline="\n"', b'newline="' + BS_N + b'"'),
    (b"newline='\n'", b"newline='" + BS_N + b"'"),
    (b'newline="\r\n"', b'newline="' + BS_N + b'"'),
]
bad = []
for path in sys.argv[1:]:
    data = open(path, "rb").read()
    new = data
    for old, rep in fixes:
        new = new.replace(old, rep)
    if new != data:
        open(path, "wb").write(new)
    try:
        py_compile.compile(path, doraise=True)
    except py_compile.PyCompileError as e:
        bad.append((path, str(e).splitlines()[-1][:120]))
print("compile failures:", bad if bad else "none")
