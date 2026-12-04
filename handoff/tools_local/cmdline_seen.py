import pathlib
def edit(path, pairs):
    p = pathlib.Path(path); s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        assert s.count(old) == n, (path, old[:70], s.count(old)); s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")
edit("umbra_core/records.py", [
("""    authorized_keys_write: int = 0
""", """    authorized_keys_write: int = 0
    # v14: set by umbra_core.assemble from the entity's own command-line
    # history (True: this exact command line was seen on an earlier day).
    # None (the synthetic generator) keeps the v5 shape rule in
    # detectors._cmdline_first_seen.
    cmdline_seen_before: bool | None = None
""", 1)])
edit("umbra_core/detectors.py", [
("""    would wrongly block them.\"\"\"
    return rec.cmdline != f"{rec.process} --user {rec.user_id}\"""",
"""    would wrongly block them.

    v14: records built from real events (umbra_core.assemble) carry
    cmdline_seen_before from the entity's command-line history; the shape
    rule above only holds for the synthetic generator, and on real
    command lines it would call every day first-seen.\"\"\"
    seen = getattr(rec, "cmdline_seen_before", None)
    if seen is not None:
        return not seen
    return rec.cmdline != f"{rec.process} --user {rec.user_id}\"""", 1)])
print("ok")
