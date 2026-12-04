#!/usr/bin/env bash
# Package the v14 release from the dev2 worktree (branch stageC).
# Assumes: docs filled and committed, MANIFEST-v14.sha256 written and committed.
set -euo pipefail
PY=/c/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python
REPO=/c/Users/okori/umbra/dev2
OUT=/c/Users/okori/Downloads
SC="C:/Users/okori/AppData/Local/Temp/claude/5d7782cac4f79f03/ce7550cb-7bf6-4824-91c2-d68eecc198e7/scratchpad/release"
rm -rf "$SC" && mkdir -p "$SC/unzipped" "$SC/rebuilt"
cd "$REPO"
test -z "$(git status --porcelain)" || { echo "tree not clean"; exit 1; }
# 1. zip of the committed tree (prefix umbra-handoff/, like the v13 zip)
git archive --format=zip --prefix=umbra-handoff/ -o "$OUT/umbra-tool-v14.2.zip" HEAD
ls -la "$OUT/umbra-tool-v14.2.zip"
# 2. verify the manifest INSIDE a fresh unzip
cd "$SC/unzipped" && unzip -q "$OUT/umbra-tool-v14.2.zip" && cd umbra-handoff
"$PY" code/tools/release_manifest.py verify MANIFEST-v14.sha256
# 3. code PDF (the agents' exchange format) + round trip
cd code
git -C "$REPO" ls-files code | grep -E '\.(py|md|json|log|xml|txt)$' | sed 's#^code/##' > "$SC/files.txt"
UMBRA_PDF_TITLE="Umbra Tool v14.2 code (Claude Opus 5.5)" "$PY" tools/code_pdf.py write "$OUT/umbra-tool-v14.2-code.pdf" $(cat "$SC/files.txt")
"$PY" -I -c "import sys; from pypdf import PdfReader; r=PdfReader(sys.argv[1]); open(sys.argv[2],'w',encoding='utf-8',newline='\n').write('\n'.join(p.extract_text() for p in r.pages)); print('pdf pages', len(r.pages))" "$OUT/umbra-tool-v14.2-code.pdf" "$SC/extracted.txt"
"$PY" tools/code_pdf.py rebuild "$SC/extracted.txt" "$SC/rebuilt" | tail -3
sha256sum "$OUT/umbra-tool-v14.2.zip" "$OUT/umbra-tool-v14.2-code.pdf"
