import pathlib
old = pathlib.Path(r"C:\Users\okori\umbra\runs\final_limits_section.md").read_text(encoding="utf-8")
for a, b in (("Perimeter engine only (scans, harvesting, lookalike domains, CT logs). Needs mail-gateway, proxy or CT-feed telemetry.",
              "Perimeter engine only (scans, harvesting, lookalike domains, CT logs), run by detect_events(perimeter=...). Needs edge, authoritative-DNS, mail-gateway, proxy or CT-feed telemetry."),
             ("Perimeter engine only (newly registered and lookalike domains, certificates). No endpoint visibility by design.",
              "Perimeter engine only (newly registered and lookalike domains, certificates), run by detect_events(perimeter=...). No endpoint visibility by design.")):
    assert old.count(a) == 1
    old = old.replace(a, b)
new = pathlib.Path(r"C:\Users\okori\umbra\runs\v142_limits_section.md").read_text(encoding="utf-8")
p = pathlib.Path("INTEGRATION.md")
t = p.read_text(encoding="utf-8")
old_s, new_s = old.strip("\n"), new.strip("\n")
assert t.count(old_s) == 1, "old block not found exactly once"
t = t.replace(old_s, new_s)
t = t.replace("runs 113 detectors (56 endpoint in 7 families, 39\nperimeter, 18 agnostic)", "runs 115 detectors (56 endpoint in 7 families, 39\nperimeter, 20 agnostic)")
assert "runs 115 detectors" in t
p.write_text(t, encoding="utf-8", newline="\n")
print("limits swapped; detector count 115")
