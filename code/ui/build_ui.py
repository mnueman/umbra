"""Build ui/umbra_console.html from the real run output.

Reads umbra_val/ui_data.json + umbra_val/results.json (written by
`python -m umbra_val.run`) and injects them into ui/template.html. The page
is static and self-contained (no network, no external scripts).
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build() -> Path:
    data = (ROOT / "umbra_val" / "ui_data.json").read_text()
    card = json.loads((ROOT / "umbra_val" / "results.json").read_text())["scorecard"]
    html = (ROOT / "ui" / "template.html").read_text()
    # "</" is escaped so log-derived strings can never close the script tag.
    html = html.replace("__DATA__", data.replace("</", "<\\/"))
    html = html.replace("__CARD__", json.dumps(card, sort_keys=True).replace("</", "<\\/"))
    out = ROOT / "ui" / "umbra_console.html"
    out.write_text(html)
    return out


if __name__ == "__main__":
    print(build())
