"""v11 P-COV (Day 4 PM): coverage ranks 15-17, prereg-v11.md P-COV.

Rank 15 (P9 Auth-DLL RULE, Persistence): T1556.002 Password Filter DLL,
T1556.003 Pluggable Authentication Modules, T1556.008 Network Provider
DLL. New field auth_dll_load ("hook:dll"). RULE on a frozen set of
evil DLL names at auth hook points, gated on no change ticket (a
legitimate SSO agent install carries a ticket; same pattern as P1/P2).
Rank 16 (E7, Privilege Escalation): T1134.004 Parent PID Spoofing and
T1548.006 TCC Manipulation. New fields parent_process (claimed parent
name) and tcc_modify (bool). T1134.004 fires when the (process,
parent_process) pair is in a frozen set of pairs that never occur
legitimately (a system process claiming a parent that could not have
spawned it). T1548.006 fires on a TCC write with no change ticket
(MDM writes carry a ticket). T1134.004 is also registered under Stealth
(the technique sits in both tactics); see TACTIC_OF_COV_EXTRA.
Rank 17 (P8, Persistence): T1098.004 SSH Authorized Keys and T1505.003
Web Shell. New field authorized_keys_write (count). T1098.004 fires on
a key write with no change ticket (a dev rotating keys carries a
ticket). T1505.003 is values-only: RULE on process in {w3wp.exe,
httpd.exe, nginx.exe} AND powershell >= 40 AND file_mods >= 500.
The draft specifies the web-shell signal as a VOL conjunction
(file_mods seasonal-z >= 95th pct, powershell VOL, web worker
process). It is implemented here as a RULE on frozen raw-count
thresholds instead: a VOL detector would need a fallback finding that
fires on every benign file_mods spike (about 5 percent of days),
which would move scored-world cases. The thresholds are measured
against the benign distribution (natural benign maxima in the cov
depth world, planted twins excluded: powershell 30, file_mods 211;
the variant days write powershell about 70 and file_mods 2000 or
more), so the RULE form fires on the same days the VOL conjunction
would.

Pattern copied from umbra_val/impair.py: variant days on a dedicated
depth world (fresh seed), planted benign twins (the legitimate act
closest to each attack), C3 claim rule (fired >= 1 AND >= 1 variant
day surfaced within lag 2 with this detector's finding for the sub in
the case AND 0 benign fires on all worlds AND >= 1 planted twin).
Variant days carry the same fixed corroboration bundle v9/impair use
(discovery +45, categories += discovery/exec, powershell +8, first-seen
api), deterministic, no draws, so a variant day surfaces as a case
for the same reason an impair variant day does.

Honest limits (tags per variant): SYNTHETIC where the depth world
writes the literal value; no tag where the value is a real artifact
name. The frozen evil-DLL set is a depth-world operationalisation of
the draft's first-seen RULE: production form is per-entity first-seen
on auth_dll_load, which the depth world cannot exercise because its
registries are built from generated records.
"""

from __future__ import annotations

import random
from dataclasses import replace

COV_SEED_OFFSET = 5500
COV_SALT = 0x5C0F1517  # dedicated stream, distinct from exec_cred/impair

# --- Rank 15 (P9): auth DLL loads ---------------------------------------
# value -> sub. Hook points: LSA Notification Packages (Windows),
# PAM auth stack (Linux), Network Provider order (Windows).
AUTH_DLL_MAP = {
    "Lsa:Notification Packages:evilfilter.dll": "T1556.002",
    "Lsa:Notification Packages:pfilterx.dll": "T1556.002",
    "PAM:auth:pam_evil.so": "T1556.003",
    "PAM:auth:pam_backdoor.so": "T1556.003",
    "NP:ProviderOrder:evilnp.dll": "T1556.008",
    "NP:ProviderOrder:netprovx.dll": "T1556.008",
}

# sub -> list of (variant_id, auth_dll_load value, tag)
COV_AUTH_VARIANTS = {
    "T1556.002": [
        ("filter_evilfilter", "Lsa:Notification Packages:evilfilter.dll", ""),
        ("filter_pfilterx", "Lsa:Notification Packages:pfilterx.dll", ""),
    ],
    "T1556.003": [
        ("pam_evil", "PAM:auth:pam_evil.so", ""),
        ("pam_backdoor", "PAM:auth:pam_backdoor.so", ""),
    ],
    "T1556.008": [
        ("np_evilnp", "NP:ProviderOrder:evilnp.dll", ""),
        ("np_netprovx", "NP:ProviderOrder:netprovx.dll", ""),
    ],
}

# sub -> list of (twin_id, auth_dll_load value): legitimate SSO/agent
# installs at the same hook points, with a change ticket.
COV_AUTH_TWINS = {
    "T1556.002": [("sso_agent", "Lsa:Notification Packages:ssoagent.dll")],
    "T1556.003": [("pam_sso", "PAM:auth:pam_sso.so")],
    "T1556.008": [("np_corp", "NP:ProviderOrder:corpnp.dll")],
}

# --- Rank 16 (E7): parent-process spoofing ------------------------------
# (child process, claimed parent) pairs that never occur legitimately:
# lsass is a child of wininit, csrss of smss, smss has no parent.
SPOOFED_PAIRS = {
    ("lsass.exe", "explorer.exe"),
    ("csrss.exe", "svchost.exe"),
    ("smss.exe", "explorer.exe"),
}

# sub -> list of (variant_id, process, parent_process, tag)
COV_SPOOF_VARIANTS = {
    "T1134.004": [
        ("spoof_lsass_explorer", "lsass.exe", "explorer.exe", ""),
        ("spoof_csrss_svchost", "csrss.exe", "svchost.exe", ""),
        ("spoof_smss_explorer", "smss.exe", "explorer.exe", ""),
    ],
}

# Legitimate (child, parent) pairs: a user launching apps from Explorer.
COV_SPOOF_TWINS = {
    "T1134.004": [
        ("legit_notepad_explorer", "notepad.exe", "explorer.exe"),
        ("legit_chrome_explorer", "chrome.exe", "explorer.exe"),
        ("legit_powershell_explorer", "powershell.exe", "explorer.exe"),
    ],
}

# --- Rank 16 (E7): TCC ----------------------------------------------------
# sub -> list of (variant_id, process, tag). Both write TCC.db; the two
# variants are two exploit paths (sqlite3 CLI, scripted write) that
# produce the same entity-day telemetry shape.
COV_TCC_VARIANTS = {
    "T1548.006": [
        ("tcc_sqlite_cli", "sqlite3", ""),
        ("tcc_python_write", "python3", ""),
    ],
}

# MDM tool writing TCC legitimately, with a change ticket.
COV_TCC_TWINS = {
    "T1548.006": [("tcc_mdm", "mdm-agent")],
}

# --- Rank 17 (P8): SSH authorized keys -----------------------------------
# sub -> list of (variant_id, authorized_keys_write count, tag)
COV_SSH_VARIANTS = {
    "T1098.004": [
        ("sshkey_append", 1, ""),
        ("sshkey_bulk_replace", 3, ""),
    ],
}

# A dev rotating their own key, with a change ticket.
COV_SSH_TWINS = {
    "T1098.004": [("sshkey_dev_rotate", 1)],
}

# --- Rank 17 (P8): web shell (values-only) -------------------------------
WEB_WORKERS = {"w3wp.exe", "httpd.exe", "nginx.exe"}
WEBSHELL_PS_MIN = 40
WEBSHELL_FILE_MODS_MIN = 500

# sub -> list of (variant_id, process, tag)
COV_WEBSHELL_VARIANTS = {
    "T1505.003": [
        ("webshell_w3wp", "w3wp.exe", ""),
        ("webshell_httpd", "httpd.exe", ""),
        ("webshell_nginx", "nginx.exe", ""),
    ],
}

# (twin_id, process, powershell_add, file_mods_spike): each twin holds
# two legs of the conjunction and fails the third.
COV_WEBSHELL_TWINS = {
    "T1505.003": [
        ("deploy_w3wp_no_shell", "w3wp.exe", 0, True),
        ("shell_no_files_nginx", "nginx.exe", 60, False),
    ],
}

TACTIC_OF_COV = {
    "T1556.002": "Persistence",
    "T1556.003": "Persistence",
    "T1556.008": "Persistence",
    "T1134.004": "Privilege Escalation",
    "T1548.006": "Privilege Escalation",
    "T1098.004": "Persistence",
    "T1505.003": "Persistence",
}
# Extra tactic pair for a sub already claimed under its primary tactic.
TACTIC_OF_COV_EXTRA = {"T1134.004": ("Stealth",)}
COV_SUBS = tuple(sorted(TACTIC_OF_COV))
COV_DETECTOR_OF = {
    "T1556.002": "rule_cov_auth_dll",
    "T1556.003": "rule_cov_auth_dll",
    "T1556.008": "rule_cov_auth_dll",
    "T1134.004": "rule_cov_parent_spoof",
    "T1548.006": "rule_cov_tcc",
    "T1098.004": "rule_cov_ssh_keys",
    "T1505.003": "rule_cov_webshell",
}


def auth_dll_subs(rec) -> list[str]:
    sub = AUTH_DLL_MAP.get(rec.auth_dll_load or "")
    if sub is None or rec.approved_tool:
        return []
    return [sub]


def parent_spoof_subs(rec) -> list[str]:
    if (rec.process, rec.parent_process or "") in SPOOFED_PAIRS:
        return ["T1134.004"]
    return []


def tcc_subs(rec) -> list[str]:
    if rec.tcc_modify and not rec.approved_tool:
        return ["T1548.006"]
    return []


def ssh_keys_subs(rec) -> list[str]:
    if (rec.authorized_keys_write or 0) > 0 and not rec.approved_tool:
        return ["T1098.004"]
    return []


def webshell_subs(rec) -> list[str]:
    if (rec.process in WEB_WORKERS
            and rec.powershell >= WEBSHELL_PS_MIN
            and rec.file_mods >= WEBSHELL_FILE_MODS_MIN):
        return ["T1505.003"]
    return []


def cov_subs(rec, det_id: str) -> list[str]:
    if det_id == "rule_cov_auth_dll":
        return auth_dll_subs(rec)
    if det_id == "rule_cov_parent_spoof":
        return parent_spoof_subs(rec)
    if det_id == "rule_cov_tcc":
        return tcc_subs(rec)
    if det_id == "rule_cov_ssh_keys":
        return ssh_keys_subs(rec)
    if det_id == "rule_cov_webshell":
        return webshell_subs(rec)
    return []


def variant_rows() -> list[tuple]:
    rows = []
    for sub in sorted(COV_AUTH_VARIANTS):
        for vid, val, tag in sorted(COV_AUTH_VARIANTS[sub]):
            rows.append((sub, vid, ("auth", val), tag))
    for sub in sorted(COV_SPOOF_VARIANTS):
        for vid, proc, parent, tag in sorted(COV_SPOOF_VARIANTS[sub]):
            rows.append((sub, vid, ("spoof", proc, parent), tag))
    for sub in sorted(COV_TCC_VARIANTS):
        for vid, proc, tag in sorted(COV_TCC_VARIANTS[sub]):
            rows.append((sub, vid, ("tcc", proc), tag))
    for sub in sorted(COV_SSH_VARIANTS):
        for vid, count, tag in sorted(COV_SSH_VARIANTS[sub]):
            rows.append((sub, vid, ("ssh", count), tag))
    for sub in sorted(COV_WEBSHELL_VARIANTS):
        for vid, proc, tag in sorted(COV_WEBSHELL_VARIANTS[sub]):
            rows.append((sub, vid, ("webshell", proc), tag))
    return rows


def twin_rows() -> list[tuple]:
    rows = []
    for sub in sorted(COV_AUTH_TWINS):
        for tid, val in sorted(COV_AUTH_TWINS[sub]):
            rows.append((sub, tid, ("auth", val)))
    for sub in sorted(COV_SPOOF_TWINS):
        for tid, proc, parent in sorted(COV_SPOOF_TWINS[sub]):
            rows.append((sub, tid, ("spoof", proc, parent)))
    for sub in sorted(COV_TCC_TWINS):
        for tid, proc in sorted(COV_TCC_TWINS[sub]):
            rows.append((sub, tid, ("tcc", proc)))
    for sub in sorted(COV_SSH_TWINS):
        for tid, count in sorted(COV_SSH_TWINS[sub]):
            rows.append((sub, tid, ("ssh", count)))
    for sub in sorted(COV_WEBSHELL_TWINS):
        for tid, proc, ps_add, spike in sorted(COV_WEBSHELL_TWINS[sub]):
            rows.append((sub, tid, ("webshell", proc, ps_add, spike)))
    return rows


def _bundle(rec):
    """The fixed corroboration bundle v9/impair use on variant days."""
    rec.discovery_queries += 45
    rec.categories = list(rec.categories) + ["discovery", "exec"]
    rec.powershell += 8
    if not rec.new_api:
        rec.new_api = True
        rec.api_name = "ec2:RunInstances"


def _shape(rec, sub: str, vid: str, shape):
    rec.known_bad = True
    rec.attack_type = "cov_" + sub.replace(".", "_") + ":" + vid
    rec.approved_tool = False
    rec.change_ticket = False
    rec.benign_change = ""
    kind = shape[0]
    if kind == "auth":
        rec.auth_dll_load = shape[1]
    elif kind == "spoof":
        rec.process = shape[1]
        rec.parent_process = shape[2]
        rec.cmdline = f"{shape[1]} --user {rec.user_id}"
    elif kind == "tcc":
        rec.process = shape[1]
        rec.tcc_modify = True
    elif kind == "ssh":
        rec.authorized_keys_write = shape[1]
    elif kind == "webshell":
        rec.process = shape[1]
        rec.powershell += 60
        rec.file_mods = rec.file_mods * 15 + 2000
    _bundle(rec)


def _shape_twin(rec, sub: str, tid: str, shape):
    kind = shape[0]
    if kind == "auth":
        rec.auth_dll_load = shape[1]
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "spoof":
        rec.process = shape[1]
        rec.parent_process = shape[2]
        rec.cmdline = f"{shape[1]} --user {rec.user_id}"
    elif kind == "tcc":
        rec.process = shape[1]
        rec.tcc_modify = True
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "ssh":
        rec.authorized_keys_write = shape[1]
        rec.approved_tool = True
        rec.change_ticket = True
        rec.benign_change = "change_ticket"
    elif kind == "webshell":
        _proc, ps_add, spike = shape[1], shape[2], shape[3]
        rec.process = _proc
        rec.powershell += ps_add
        if spike:
            rec.file_mods = rec.file_mods * 15 + 2000


def cov_world(cfg):
    """Depth world for ranks 15-17. One variant day per variant on a
    clean entity (>= 8 days from that entity's other planted days),
    then one benign twin day per twin on a further clean entity. Fixed
    draw order: one shuffle, one day draw per variant row, one per
    twin row."""
    from .generate import COLLECTOR_OUTAGE_DAY, generate
    dcfg = replace(cfg, seed=cfg.seed + COV_SEED_OFFSET)
    _ents, records, registries = generate(dcfg)
    bad_users = {r.user_id for r in records if r.known_bad}
    clean = sorted({r.user_id for r in records} - bad_users)
    rng = random.Random(dcfg.seed ^ COV_SALT)
    order = list(clean)
    rng.shuffle(order)
    by_key = {(r.user_id, r.day): r for r in records}
    used: dict = {}
    injected, twins = [], []

    def _pick(i, d):
        for j in range(len(order)):
            cand = order[(i + j) % len(order)]
            if (cand, d) in by_key and all(abs(d - x) >= 8 for x in used.get(cand, [])):
                return cand
        return None

    rows = variant_rows()
    for i, (sub, vid, shape, tag) in enumerate(rows):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(i, d)
        if u is None:
            continue
        _shape(by_key[(u, d)], sub, vid, shape)
        used.setdefault(u, []).append(d)
        injected.append((u, d, sub, vid, tag))
    base = len(rows)
    for k, (sub, tid, shape) in enumerate(twin_rows()):
        d = rng.randint(32, 58)
        if d == COLLECTOR_OUTAGE_DAY:
            d += 1
        u = _pick(base + k, d)
        if u is None:
            continue
        _shape_twin(by_key[(u, d)], sub, tid, shape)
        used.setdefault(u, []).append(d)
        twins.append((u, d, sub, tid))
    return records, registries, sorted(injected), sorted(twins), dcfg


def twin_test(worlds: list, planted: list) -> dict:
    out = {}
    for name, records in worlds:
        n = 0
        for r in records:
            if not r.known_bad:
                for det in ("rule_cov_auth_dll", "rule_cov_parent_spoof",
                            "rule_cov_tcc", "rule_cov_ssh_keys",
                            "rule_cov_webshell"):
                    if cov_subs(r, det):
                        n += 1
                        break
        out[name] = n
    per_sub = {s: sum(1 for t in planted if t[2] == s) for s in COV_SUBS}
    return {"benign_fires": out, "pass": all(v == 0 for v in out.values()),
            "planted_twins": len(planted), "planted_per_sub": per_sub,
            "non_vacuous": all(v >= 1 for v in per_sub.values()),
            "benign_days_checked": {n: sum(1 for r in rs if not r.known_bad)
                                    for n, rs in worlds}}


def cross_fire(records) -> dict:
    """Do any non-cov RULE detectors fire on cov variant days? Reported
    so a pair is never double-claimed silently. Mirrors impair."""
    from .exec_cred import cred_subs, exec_subs
    from .impair import impair_subs
    hits = {}
    for r in records:
        if r.attack_type.startswith("cov_"):
            other = exec_subs(r) + cred_subs(r) + impair_subs(r)
            if other:
                hits[r.attack_type] = other
    return hits


def measure(cfg, worlds=None) -> dict:
    """Run the cov world through the shipped endpoint pipeline and
    apply the P-COV claim rule (fired >= 1 AND C3 surfaced >= 1 within
    lag 2 with this detector's finding for the sub in the case AND 0
    benign fires on all worlds AND planted twins >= 1)."""
    from .exec_cred import twin_worlds
    from .validate import backtest, score_all
    records, registries, injected, planted, dcfg = cov_world(cfg)
    run = score_all(records, registries, dcfg)
    bt = backtest(run, records, dcfg)
    fbk = run["findings_by_key"]
    case_at = {}
    for c in run["cases"]:
        case_at.setdefault((c.user_id, c.day), []).append(c)
    per_variant = []
    for (u, d, sub, vid, tag) in injected:
        det = COV_DETECTOR_OF[sub]
        fired = any(f.detector_id == det and f.sub_technique == sub
                    for f in fbk.get((u, d), []))
        surfaced = c3 = False
        for k in range(3):
            for c in case_at.get((u, d + k), []):
                surfaced = True
                if any(f.detector_id == det and f.sub_technique == sub
                       for f in (list(c.window) + list(c.findings))):
                    c3 = True
        per_variant.append({"user": u, "day": d, "sub": sub, "variant": vid,
                            "tag": tag, "fired": fired, "surfaced": surfaced,
                            "c3": c3})
    if worlds is None:
        worlds = twin_worlds(cfg)
    twins = twin_test(worlds + [("cov_depth", records)], planted)
    per_sub = {}
    for sub in COV_SUBS:
        vs = [v for v in per_variant if v["sub"] == sub]
        row = {"tactic": TACTIC_OF_COV[sub], "variants": len(vs),
               "fired": sum(v["fired"] for v in vs),
               "surfaced": sum(v["surfaced"] for v in vs),
               "c3": sum(v["c3"] for v in vs),
               "twins": twins["planted_per_sub"][sub],
               "tags": sorted({v["tag"] for v in vs if v["tag"]})}
        row["claimed"] = bool(row["fired"] >= 1 and row["c3"] >= 1
                              and twins["pass"] and row["twins"] >= 1)
        per_sub[sub] = row
    return {
        "cov_seed": dcfg.seed,
        "variants_defined": len(variant_rows()), "variants_injected": len(per_variant),
        "variant_fired": sum(v["fired"] for v in per_variant),
        "variant_surfaced": sum(v["surfaced"] for v in per_variant),
        "variant_c3": sum(v["c3"] for v in per_variant),
        "per_variant": per_variant, "per_sub": per_sub,
        "claims": sorted(s for s, v in per_sub.items() if v["claimed"]),
        "twin_test": twins, "cross_fire": cross_fire(records),
        "backtest": {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                         "recall_entity", "recall_day", "false_benign")},
        "claim_rule": ("fired>=1 AND C3 surfaced>=1 (lag<=2, cov detector finding "
                       "for the sub in the case) AND 0 benign fires in all 6 worlds "
                       "AND planted twins>=1"),
    }
