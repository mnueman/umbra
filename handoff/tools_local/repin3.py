import pathlib
p = pathlib.Path("umbra_core/config.py"); s = p.read_text(encoding="utf-8")
H = "# v14 re-pin (PREREG-v14-ADDENDUM-2 P-REFREEZE-2, sha256 98ceb4f3...): the v13\n# multiday layer moves this grid's measured outputs; the frozen value still\n# wins on 5 independent runs (Windows / Python 3.12 and Linux / Python 3.13).\n"
for name, old, new in (
    ("RANGE_GRID_HASH", "b76b463e43e2f2ea9c7c86cfdd1ba3c31645a7ab6287d87557d5d9933917f27e",
     "acce7c940874730a1534e6402a8e0292d9e82c2829ab5e5745c5aab96f5a4a27"),
    ("NEAR_MISS_GRID_HASH", "2b04babb26e7fe771ce8e80f0bb468182aca7907797ff3bd7676ead677f692f9",
     "0893dffd16253075e25540d64a02e63ba656fb05a55b797047b8b67618c02445"),
    ("ADJACENCY_GRID_HASH", "2962b475bb6349c2fe534d557094b06b3d7573fb3439b8dcf7b42259e33907a0",
     "9f1e92ce9ae0755c6ea3cc9d272b1b88f2d51cdadfd9947de937ed812c5aa56e")):
    line = f'{name} = "{old}"'
    assert s.count(line) == 1, name
    s = s.replace(line, H + f"# v13 pin was {old}.\n" + f'{name} = "{new}"')
p.write_text(s, encoding="utf-8", newline="\n"); print("ok")
