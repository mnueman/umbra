"""P-ATTACKIDS: replace the 4 dead ATT&CK literals in agnostic.py with their
v19.2 successors (attack_ids.REVOKED_BY), asserting the map first."""
import pathlib
import sys

sys.path.insert(0, ".")
from umbra_core.attack_ids import REVOKED_BY  # noqa: E402

assert REVOKED_BY["T1562.004"] == "T1686"
assert REVOKED_BY["T1562.008"] == "T1685.002"
assert REVOKED_BY["T1562.001"] == "T1685"

p = pathlib.Path("umbra_core/agnostic.py")
s = p.read_text(encoding="utf-8")
pairs = [
    ('(re.compile(r"(?i)\\bno\\s+logging\\b|\\bno\\s+logging\\s+(host|trap|on)\\b"), "T1562.004", "Impair Defenses"),',
     '(re.compile(r"(?i)\\bno\\s+logging\\b|\\bno\\s+logging\\s+(host|trap|on)\\b"), "T1686", "Impair Defenses"),'),
    ('(re.compile(r"(?i)\\bno\\s+(ip\\s+)?access-(group|list)\\b"), "T1562.004", "Impair Defenses"),',
     '(re.compile(r"(?i)\\bno\\s+(ip\\s+)?access-(group|list)\\b"), "T1686", "Impair Defenses"),'),
    ('     lambda e: True, "T1562.008", "Impair Defenses"),',
     '     lambda e: True, "T1685.002", "Impair Defenses"),'),
    ('     lambda e: True, "T1562.001", "Impair Defenses"),',
     '     lambda e: True, "T1685", "Impair Defenses"),'),
]
for old, new in pairs:
    assert s.count(old) == 1, (old, s.count(old))
    s = s.replace(old, new)
note = ('DEVICE_CMD_RULES = [\n'
        '    # v14 P-ATTACKIDS (PREREG-v14-ADDENDUM-5): T1562.004 is revoked in ATT&CK\n'
        '    # v19.2; its successor from the bundle\'s revoked-by map is T1686\n'
        '    # (technique level). Likewise below: T1562.008 -> T1685.002 and\n'
        '    # T1562.001 -> T1685. tests/test_v14_attack_ids_live.py guards this.\n')
assert s.count("DEVICE_CMD_RULES = [\n") == 1
s = s.replace("DEVICE_CMD_RULES = [\n", note, 1)
p.write_text(s, encoding="utf-8", newline="\n")
print("replaced 4 literals")
