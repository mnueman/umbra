import pathlib
BS = chr(92)
def edit(path, pairs):
    p = pathlib.Path(path); s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:70], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")

edit("umbra_core/triage.py", [
    ("bool(ABORT_SCAFFOLD.search(text)) " + BS + "\n        or rec.injection\n",
     "bool(ABORT_SCAFFOLD.search(text))\n", 1),
])
edit("umbra_core/features.py", [
    ("def fit(self, records: list[DayRecord], exclude_known_bad: bool = True,\n            prior:",
     "def fit(self, records: list[DayRecord],\n            confirmed_bad: frozenset = frozenset(),\n            prior:", 1),
    ("        if exclude_known_bad:\n", "        if confirmed_bad:\n", 1),
    ("            # Poisoning guard: entities/days with known-bad labels never\n",
     "            # Poisoning guard: analyst-confirmed malicious entity-days never\n", 1),
    ("            train = [r for r in train if not r.known_bad]\n",
     "            train = [r for r in train if (r.user_id, r.day) not in confirmed_bad]\n", 1),
    ("            # with exclude_known_bad=True and its own quarantine, so it\n",
     "            # with confirmed_bad excluded and its own quarantine, so it\n", 1),
    ("            bad_keys = {(r.user_id, r.day) for r in records if r.known_bad}\n",
     "            bad_keys = set(confirmed_bad)\n", 1),
])
edit("umbra_core/detectors.py", [
    ("    def fit(self, records: list[DayRecord], quarantine=None):\n",
     "    def fit(self, records: list[DayRecord], quarantine=None,\n            confirmed_bad: frozenset = frozenset()):\n", 1),
    ("        self._qkeys = quarantine.keys() if quarantine is not None else set()\n",
     "        self._qkeys = quarantine.keys() if quarantine is not None else set()\n"
     "        self._confirmed_bad = frozenset(confirmed_bad)\n", 1),
    ("            cal_b = _B(cal_cfg).fit(records)\n",
     "            cal_b = _B(cal_cfg).fit(records, confirmed_bad=self._confirmed_bad)\n", 1),
    ("                        if hi - hold <= r.day < hi and not r.known_bad\n",
     "                        if hi - hold <= r.day < hi\n"
     "                        and (r.user_id, r.day) not in self._confirmed_bad\n", 1),
    ("                and not r.known_bad\n",
     "                and (r.user_id, r.day) not in getattr(self, \"_confirmed_bad\", frozenset())\n", 1),
])
edit("umbra_core/logging_channel.py", [
    ("    def fit(self, records: list[DayRecord], baseline_version: str = \"\") -> \"GapModel\":\n",
     "    def fit(self, records: list[DayRecord], baseline_version: str = \"\",\n"
     "            confirmed_bad: frozenset = frozenset()) -> \"GapModel\":\n", 1),
    ("            if lo <= r.day < hi and not r.known_bad:\n",
     "            if lo <= r.day < hi and (r.user_id, r.day) not in confirmed_bad:\n", 1),
])
edit("umbra_core/quarantine.py", [
    ("                     champion_run=None) -> Quarantine:\n",
     "                     champion_run=None,\n"
     "                     confirmed_bad: frozenset = frozenset()) -> Quarantine:\n", 1),
    ("                            train_days: int, champion_cases=None) -> set:\n",
     "                            train_days: int, champion_cases=None,\n"
     "                            confirmed_bad: frozenset = frozenset()) -> set:\n", 1),
    ("        if r.known_bad and lo <= r.day < hi:\n", "        if (r.user_id, r.day) in confirmed_bad and lo <= r.day < hi:\n", 2),
])
print("edits ok")
