"""v14: source hygiene for every Python file in the release.

Three silent bugs this session came from escapes and line endings: a regex
word boundary written as a backspace byte (a rule that could never match),
a "\\net.exe" path whose "\\n" became a newline, and CRLF line endings
written by pathlib on Windows (sha256 of every touched file differed from a
Linux checkout). Each file must therefore compile with SyntaxWarning
promoted to an error, and contain no CR byte and no control character other
than tab and newline."""
import pathlib
import warnings

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = sorted(p for d in ("umbra_core", "umbra_val", "tests", "tools")
               for p in (ROOT / d).rglob("*.py") if "__pycache__" not in p.parts)


def test_scan_is_not_vacuous():
    assert len(FILES) > 80


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_compiles_without_syntax_warnings(path):
    src = path.read_text(encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("error", SyntaxWarning)
        compile(src, str(path), "exec")


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_lf_only_and_no_control_bytes(path):
    data = path.read_bytes()
    assert b"\r" not in data, "CR byte (CRLF line ending?)"
    bad = sorted({b for b in data if b < 32 and b not in (9, 10)})
    assert not bad, f"control bytes {bad}"
