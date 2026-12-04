"""Write every source file into one PDF that survives text extraction, and
rebuild the tree from that PDF's text, byte for byte.

Why: Day 1's code PDF lost all indentation when extracted to text, so the
Python could not be rebuilt mechanically (Claude rebuilt it by hand and
verified it against Day 1's published hashes). This format makes the
round trip mechanical:

  * every line is printed as  NNNN|II|<text>  where II is the number of
    leading spaces (indentation as a number, so extraction cannot eat it),
    and long lines continue on following rows as  ....+|<rest>
  * inside <text>, every run of 2+ spaces is printed as the same number of
    U+00B7 middle dots; single spaces stay spaces. Rebuild maps every
    middle dot back to a space (no source file contains one)
  * each file starts with  === FILE <path> sha256=<hex> lines=<n> ===
    so the rebuild can verify each file byte for byte

Usage:
  python tools/code_pdf.py write OUT.pdf FILE...    (from the repo root)
  python tools/code_pdf.py write-parts PREFIX FILE... (v7: parts of at
                                                    most 15500 base64 chars)
  python tools/code_pdf.py rebuild TEXT.txt OUTDIR  (TEXT = pdftotext or
                                                    pypdf output)
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

DOT = chr(0xB7)
WRAP = 118


def _encode(line: str) -> str:
    return re.sub(r" {2,}", lambda m: DOT * len(m.group(0)), line)


def rows(files: list[str]) -> list:
    """Every printed row, in order, as (text, font). v7 (Claude): split out
    of write() so write_parts() can cut the same row stream into several
    PDFs. Rebuild works on the concatenated text, so a file may span parts."""
    out = []
    for path in files:
        data = Path(path).read_bytes()
        assert DOT.encode() not in data, f"{path} contains a middle dot"
        text = data.decode("utf-8")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines = lines[:-1]
            trailing_nl = True
        else:
            trailing_nl = False
        digest = hashlib.sha256(data).hexdigest()
        out.append((f"=== FILE {path} sha256={digest} lines={len(lines)} "
                    f"final_newline={int(trailing_nl)} ===", "Courier-Bold"))
        for i, line in enumerate(lines, 1):
            raw = line.replace("\t", "    ")
            body = raw.lstrip(" ")
            ind = len(raw) - len(body)
            enc = _encode(body)
            # v4 (Claude): some PDF text extractors trim a single space at
            # a wrap boundary or line end (Muse's ui_data.json and
            # Claude's ui/template.html each lost one on Day 2). A line
            # that wraps gets EVERY space as a middle dot, and a trailing
            # space always does; rebuild maps every dot back to a space.
            if len(enc) > WRAP:
                enc = enc.replace(" ", DOT)
            elif enc.endswith(" "):
                enc = enc[:-1] + DOT
            head, rest = enc[:WRAP], enc[WRAP:]
            out.append((f"{i:04d}|{ind:02d}|{head}", "Courier"))
            while rest:
                out.append((f"....+|{rest[:WRAP]}", "Courier"))
                rest = rest[WRAP:]
        out.append((f"=== END {path} ===", "Courier-Bold"))
        out.append(("", "Courier"))
    return out


def render(out: str, rowlist: list, title: str) -> int:
    from reportlab.lib.pagesizes import A4
    from reportlab import rl_config
    from reportlab.pdfgen import canvas
    rl_config.useA85 = 0
    rl_config.invariant = 1  # byte-identical PDF for identical input
    # Tall pages (14400 pt, the PDF maximum) so each page is one large
    # deflate stream: about half the bytes of A4 pages for the same text.
    w, h = A4[0], 14400
    c = canvas.Canvas(out, pagesize=(w, h), pageCompression=1)
    c.setTitle(title)
    size, lead, top, left = 6.6, 8.2, h - 36, 28
    per_page = int((top - 30) / lead) + 1
    state = {"page": 1, "buf": []}

    def flush():
        # One text object per page keeps the PDF small; extraction order is
        # unchanged (one line per row, top to bottom).
        t = c.beginText(left, top)
        t.setLeading(lead)
        cur = None
        for text, font in state["buf"]:
            if font != cur:
                t.setFont(font, size, lead)
                cur = font
            t.textLine(text)
        c.drawText(t)
        c.setFont("Helvetica", 7)
        c.drawString(left, 18, f"{title}  page {state['page']}")
        state["buf"] = []

    for text, font in rowlist:
        if len(state["buf"]) >= per_page:
            flush()
            c.showPage()
            state["page"] += 1
        state["buf"].append((text, font))
    flush()
    c.save()
    return Path(out).stat().st_size


def write(out: str, files: list[str], title: str) -> None:
    render(out, rows(files), title)


def write_parts(prefix: str, files: list[str], title: str,
                max_b64: int = 15500) -> list[str]:
    """v7 (Claude): cut the row stream into PDFs whose base64 is at most
    max_b64 characters each (mail tooling truncates larger attachments).
    Extract each part's text with pypdf, concatenate in part order and
    rebuild as usual. Each part is greedy: the most rows that fit."""
    import math
    allrows = rows(files)
    max_bytes = (max_b64 // 4) * 3
    outs, i, n = [], 0, 1
    while i < len(allrows):
        lo, hi = 1, len(allrows) - i
        tmp = f"{prefix}.tmp.pdf"
        t = f"{title} part {n:02d}"
        if render(tmp, allrows[i:i + hi], t) <= max_bytes:
            lo = hi
        else:
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if render(tmp, allrows[i:i + mid], t) <= max_bytes:
                    lo = mid
                else:
                    hi = mid - 1
        out = f"{prefix}{n:02d}.pdf"
        render(out, allrows[i:i + lo], t)
        outs.append(out)
        i += lo
        n += 1
    Path(f"{prefix}.tmp.pdf").unlink(missing_ok=True)
    return outs


def rebuild(text: str, outdir: str) -> dict:
    out = Path(outdir)
    results = {}
    cur, lines, meta = None, [], {}
    for raw in text.splitlines():
        s = raw.strip("\r")
        m = re.match(r"^=== FILE (\S+) sha256=([0-9a-f]{64}) lines=(\d+) final_newline=(\d) ===$", s.strip())
        if m:
            cur, lines = m.group(1), []
            meta = {"sha": m.group(2), "n": int(m.group(3)), "nl": m.group(4) == "1"}
            continue
        if cur and s.strip() == f"=== END {cur} ===":
            body = "\n".join(lines) + ("\n" if meta["nl"] else "")
            p = out / cur
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body.encode("utf-8"))
            got = hashlib.sha256(body.encode("utf-8")).hexdigest()
            results[cur] = {"ok": got == meta["sha"] and len(lines) == meta["n"],
                            "lines": len(lines)}
            cur = None
            continue
        if cur is None:
            continue
        # v6 (Claude Day 3 reply): Muse found pypdf can merge a page's
        # footer ("<title>  page N") onto the same extracted line as the
        # last code row of that page, so the row no longer starts with
        # NNNN| and was silently dropped (4 lines on Day 2). Strip a
        # leading footer before matching. The sha256 + line-count check
        # still catches anything this does not repair.
        # v14 (Claude Opus 5.5): line numbers are written as {i:04d}, i.e. AT
        # LEAST 4 digits; a file over 9999 lines gets 5-digit prefixes, which
        # the old exactly-4-digit patterns dropped (found on a 12630-line run
        # record). {4,} reads both; 4-digit PDFs parse exactly as before.
        fm = re.match(r"^.*?page \d+\s*((?:\d{4,}\|\d{2}\||\.\.\.\.\+\|).*)$", s)
        if fm and not re.match(r"^(\d{4,})\|(\d{2})\|", s) \
                and not s.startswith("....+|"):
            s = fm.group(1)
        m1 = re.match(r"^(\d{4,})\|(\d{2})\|(.*)$", s)
        m2 = re.match(r"^\.\.\.\.\+\|(.*)$", s)
        if m1:
            lines.append(" " * int(m1.group(2)) + m1.group(3).replace(DOT, " "))
        elif m2 and lines:
            lines[-1] += m2.group(1).replace(DOT, " ")
    return results


if __name__ == "__main__":
    if sys.argv[1] == "write-parts":
        import os
        for p in write_parts(sys.argv[2], sys.argv[3:],
                             os.environ.get("UMBRA_PDF_TITLE", "Umbra code (Claude)")):
            print(p)
    elif sys.argv[1] == "write":
        # v6: title from UMBRA_PDF_TITLE so each day's PDF names itself.
        import os
        write(sys.argv[2], sys.argv[3:],
              os.environ.get("UMBRA_PDF_TITLE", "Umbra code (Claude)"))
    else:
        res = rebuild(Path(sys.argv[2]).read_text(encoding="utf-8"), sys.argv[3])
        bad = [k for k, v in res.items() if not v["ok"]]
        print(f"{len(res)} files rebuilt, {len(res) - len(bad)} byte-identical")
        for k in bad:
            print("MISMATCH", k)
