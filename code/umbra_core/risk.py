"""Entity risk ledger + surface gate (proposal §Anomaly scoring).

Scores sum per entity with time decay; per-pack cap so one noisy pack
cannot dominate; x1.5 bonus at >=3 distinct tactics in the window.
An entity surfaces only when its risk crosses a threshold AND at least
two independent detector families fired - or one family fired on a
critical / privileged entity.

v2 (Day 2): "independent" now means independent EVIDENCE CHANNELS. A
non-privileged entity needs >= cfg.min_channels distinct corroborating
channels (MULTI never counts) as well as >= 2 families. v1 accepted
vol_failed_logons + peer_failed_logons (same raw count) as two families. The fixed daily case budget is enforced by
ranking surfaced entities per day and keeping the top N.

v3 (Day 2): the LOGGING channel (telemetry gap) contributes gap points
to the risk score (gap_score x 0.4, capped at 40) when the gap is >=
the surface bar, and counts as the "logging" corroborating channel.
The narrow corroboration exception (research §A.6b): a case may surface
on the gap exception instead of the 2-family / 2-channel rule when
gap_score >= 70 AND (a T1685.* rule fired on the same host in the same
24h window OR a privileged-action detector fired OR the gap is
unexplained on a critical asset). The exception is behind
cfg.gap_exception; with it OFF the gap contributes nothing at all, so
the harness can measure stealth recall on vs off. The exception waives
the corroboration rule, never the risk bar: the case still needs
risk >= t_surface / t_critical (gap points included).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .config import (DEFAULT, GAP_POINTS_CAP, GAP_POINTS_PER_SCORE,
                     GAP_PRIV_ACTION_TECHNIQUES, Config)
from .detectors import DETECTOR_ROOT_EVIDENCE, NON_CORROBORATING, Finding

# v5: synthetic channel added by the kill-chain adjacency ledger. It is a
# channel-completion marker, not a data source, so it lives here, never
# in detectors.CHANNEL, and never enters the union computation.
ADJACENCY_CHANNEL = "adjacency"

# v5: families that block triage-queue entry (a reason explains no RULE,
# MULTI, SEQ or TREND finding). Checked on the 2-day case window.
TRIAGE_BLOCKING_FAMILIES = {"RULE", "MULTI", "SEQ", "TREND"}


@dataclass
class EntityCase:
    user_id: str
    day: int
    risk: float
    families: set
    tactics: set
    findings: list = field(default_factory=list)
    privileged: bool = False
    critical: bool = False
    channels: set = field(default_factory=set)  # v2: corroborating channels
    window: list = field(default_factory=list)  # v2: findings in the risk window
    gap_score: float = 0.0  # v3: LOGGING channel gap score for the case day
    gap_exception: bool = False  # v3: surfaced via the gap exception
    gap_explanation: str = ""  # v3: explanation code travelling with the gap
    near_miss: bool = False  # v4: surfaced via the near-miss ledger
    near_miss_link: str = ""  # v4: "user:day" of the earlier linked day
    near_miss_union: set = field(default_factory=set)  # v4: channels of both days
    adjacency: bool = False  # v5: surfaced via the kill-chain adjacency ledger
    adjacency_link: str = ""  # v5: "user:day" of the leg 1 partner day
    adjacency_pair: str = ""  # v5: "Credential Access->Lateral Movement" or "->Privilege Escalation"
    carryover_points: float = 0.0  # v5: decayed risk carried from yesterday (0.0 = OFF)
    carryover_from: str = ""  # v5: "user:d-1" of the near-miss day carried from
    triage_queue: bool = False  # v5: routed to the benign fast-path triage queue
    rule_anchor: bool = False  # v8 P1: surfaced via the RULE anchor (exactly 2 channels)


def entity_risk(findings: list[Finding], now_day: int, cfg: Config = DEFAULT):
    """Proposal's entity_risk, adapted to day granularity (24h half-life)."""
    per_pack: dict[str, float] = defaultdict(float)
    families, tactics, channels = set(), set(), set()
    for f in findings:
        if f.pct < cfg.min_pct:
            continue
        age_h = max(0, (now_day - f.day)) * 24.0
        decay = 0.5 ** (age_h / cfg.half_life_h)
        points = f.weight * 10 * (f.pct - cfg.min_pct) / (1 - cfg.min_pct) * decay
        per_pack[f.detector_id] = min(cfg.pack_cap, per_pack[f.detector_id] + points)
        families.add(f.family)
        if f.channel and f.channel not in NON_CORROBORATING \
                and f.pct >= cfg.channel_min_pct:
            channels.add(f.channel)
        if f.pct >= 0.99:
            tactics.add(f.tactic)
    if getattr(cfg, "seq_category_ancestry", False) and "seq" in channels:
        # v10 R9: seq counts only if some qualifying seq finding's window
        # holds a category whose own channel is not already counted.
        others = channels - {"seq"}
        if not any(f.channel == "seq" and f.pct >= cfg.channel_min_pct
                   and f.pct >= cfg.min_pct and set(f.burst_channels) - others
                   for f in findings):
            channels = others
    score = sum(per_pack.values())
    if len(tactics) >= cfg.multi_tactic_min:
        score *= cfg.multi_tactic_bonus
    return score, families, tactics, channels


def gap_exception_met(gap_score: float, window: list, rec,
                      explanation_code: str = "unexplained",
                      cfg: Config = DEFAULT, components: dict | None = None) -> bool:
    """v3 narrow exception (research §A.6b). True only when the gap is
    >= the bar AND one of the independent corroborations holds.
    `window` is the 2-day risk window of findings; `rec` is the case-day
    record (for the critical-asset leg, which additionally requires the
    gap to be genuinely unexplained - an explained gap on a critical
    host is maintenance, not an incident).
    v5 leg 5: the new Bromiley components are themselves two independent
    measurements, not one fact restating itself. Silent suppression is
    an alive heartbeat (agent channel) plus absent logs (volume
    channel). Flood plus seq is a volume-model measurement plus a
    sequence measurement. A service-stop tombstone (System log event)
    plus absent volume (Security channel silence) is two logs
    disagreeing. Log-full plus silence is a tombstone plus silence."""
    if gap_score < cfg.gap_surface_bar:
        return False
    t1685_rule = any(f.detector_id == "rule_log_clear" and f.day >= rec.day - 1
                     for f in window)
    priv_action = any(f.technique in GAP_PRIV_ACTION_TECHNIQUES
                      for f in window if f.day >= rec.day - 1)
    unexplained_critical = (rec.critical and explanation_code == "unexplained")
    # v4 leg 4: cross-source reconciliation. The evidence is already two
    # independent sources disagreeing (the host's own log vs the off-host
    # forwarder's copy, written seconds apart by different systems), and
    # the only benign generator of interior-missing records (vendor
    # dedupe) is 1-4 records, below RECON_INTERIOR_MIN. A first draft
    # also required a same-day non-logging finding >= channel_min_pct:
    # measured, it surfaced 1/3 renumbering attacks, the same as the
    # exception OFF, because the deletion removes exactly the activity
    # that finding needs. The risk bar still applies.
    recon_plus = bool(components and "recon_interior" in components)
    # v5 leg 5: Bromiley quiet-variant components, with an explanation
    # gate so an explained benign shape cannot ride the leg.
    comp = components or {}
    service_stop = bool(getattr(rec, "tamper_1100", False)
                        or getattr(rec, "tamper_7036", False)
                        or getattr(rec, "tamper_6006_no_6005", False))
    leg5 = False
    if explanation_code in ("unexplained", "service_stopped", "log_full"):
        if "silent_suppression" in comp or "flood_rollover" in comp:
            leg5 = True
        elif "log_full" in comp and rec.vol_log_events == 0:
            leg5 = True
        elif "tamper_silence" in comp and service_stop:
            leg5 = True
    return bool(t1685_rule or priv_action or unexplained_critical
                or recon_plus or leg5)


# v8 P1: RULE-anchored 2-channel rule (prereg-v8.md P1, research B6).
# A RULE-family CORROBORATE at pct 1.0 is the anchor signal (comms-spec
# 2.7): the bus will carry it as a signal, but this rule does not import
# the bus (parallel workstream owns it); the anchor is evaluated here,
# in the case-surfacing logic, directly.
#
# Legitimate-twin verdicts, per RULE detector (frozen). A detector
# qualifies as an anchor only if its pattern has NO documented legitimate
# twin. Verified per detector from detectors.py + generate.py + the
# research, not taken from Claude's table: his table implies
# rule_lsass_access qualifies, but the generator documents a benign twin
# for it (see below), so it does NOT qualify as implemented.
RULE_ANCHOR_TWIN_VERDICTS = {
    # detector_id -> (qualifies_as_anchor, reason).
    "rule_lsass_access": (False,
        "Has a twin: the generator documents privileged admin procdump "
        "setting lsass_access at p 0.003/day, labelled 'rule FP' in "
        "generate.py. Bromiley 1.3 (Mimikatz has no twin) is about the "
        "Mimikatz tool pattern; this detector reads only the boolean, "
        "not the process/cmdline, so it cannot tell Mimikatz from "
        "procdump. Narrowing the detector to the Mimikatz pattern is a "
        "detector change, not a P1 change."),
    "rule_log_clear": (False,
        "Has a twin: privileged admin log maintenance sets log_clears "
        "at p 0.004/day with the tombstone written (generate.py). A "
        "clear by itself is a legitimate admin act."),
    "rule_uac_bypass_binary": (True,
        "No twin: benign elevation is always consent.exe; no benign "
        "path sets a bypass binary (fodhelper, eventvwr, "
        "computerdefaults, sdclt, slui) as the elevating process. "
        "Legitimate elevation goes through consent; the bypass pattern "
        "is the binary elevating without it."),
    "rule_intel_dest": (True,
        "No twin: intel_hit is set only on exfil attack days in the "
        "generator, and egress to a destination on a known-bad intel "
        "list has no documented legitimate use. Caveat: intel-list "
        "quality is external; a stale list entry is the residual risk."),
    "rule_log_unreferenced": (True,
        "No twin AT the detector threshold: benign vendor dedupe is 1-4 "
        "interior records, below RECON_INTERIOR_MIN (5); attacks set "
        "20-200. The threshold is what makes it twin-free."),
    "rule_lolbin": (False,
        "Has a twin: LOLBins are legitimate admin tools by definition "
        "(rundll32, mshta, msiexec, mmc, msbuild). The off-hours / "
        "powershell / adjacency gate narrows the pattern but does not "
        "remove the twin: an admin running mshta or msbuild with "
        "PowerShell at off-hours is plausible legitimate use."),
    "rule_accessibility_binary": (False,
        "Has a twin: sethc, utilman and magnify are legitimate Windows "
        "accessibility binaries. The detector checks the name only, not "
        "hash or location, so a legitimate invocation fires it."),
    "rule_masquerade": (False,
        "Has twins: several patterns under one detector, some with "
        "legitimate twins (argv0 mismatch from legitimate wrappers, "
        "location-based hits from portable apps). Not twin-free as a "
        "detector."),
    "rule_cmdline_obfuscation": (False,
        "Has a twin: encoded PowerShell and compile binaries are used "
        "by legitimate admins, SCCM and installers."),
    # v9 (Claude, Day 4 reply): the generator has NO benign twin for
    # either detector (measured: 0 benign fires on 5 worlds), which makes
    # the generator twin test vacuous, not passed. Real fleets have
    # twins for both (aws ssm send-command, docker/kubectl exec and
    # python -c one-liners from automation; reg save of hives by backup
    # agents). Anchoring on a vacuous twin test would be the same error
    # Muse caught for lsass, so neither anchors.
    "rule_interp_exec": (False,
        "Generator twin test vacuous (no benign cmdline matches by "
        "construction); real twins: sanctioned automation running "
        "interpreters, cloud run-command and container exec."),
    "rule_cred_dump": (False,
        "Generator twin test vacuous; real twins: backup agents saving "
        "registry hives, AD tooling using IFM for DC promotion."),
    # v10 (Claude, Day 4 3 PM continuation, PREREG-v10 R1). Measured
    # before this entry was written: the admin procdump twin now writes
    # its real command line and exists in all 5 worlds (scored 4,
    # holdouts 2/3/5, range 5 twin days); rule_lsass_tool fires on 0 of
    # them and on 0 benign days anywhere, and on 5/5 lsass attack days
    # per world. procdump -ma lsass is excluded from the pattern on
    # purpose (it IS the twin), so the twin test is non-vacuous.
    "rule_lsass_tool": (True,
        "Non-vacuous twin test passed: the documented admin twin "
        "(procdump -ma lsass) is in the generator on every world and "
        "never matches the tool pattern (comsvcs MiniDump by name or "
        "ordinal, sekurlsa::, mimikatz, nanodump, pypykatz, lsassy, "
        "handlekatz). Residual: an attacker using procdump looks like "
        "the admin and is not anchored (evasion table)."),
    "rule_impair_defense": (False,
        "Not pre-registered as an anchor this run (PREREG-v10 R2 is a "
        "coverage change); planted twins pass, anchoring is a Day 5 "
        "decision."),
    # v11 P-COV (Day 4 PM, prereg-v11 P-COV): coverage change, not
    # pre-registered as anchors. Planted twins pass (see cov1517.py);
    # anchoring is a Day 5 decision.
    "rule_cov_auth_dll": (False,
        "Not pre-registered as an anchor this run (P-COV is a coverage "
        "change); planted twins pass, anchoring is a Day 5 decision."),
    "rule_cov_parent_spoof": (False,
        "Not pre-registered as an anchor this run (P-COV is a coverage "
        "change); planted twins pass, anchoring is a Day 5 decision."),
    "rule_cov_tcc": (False,
        "Not pre-registered as an anchor this run (P-COV is a coverage "
        "change); planted twins pass, anchoring is a Day 5 decision."),
    "rule_cov_ssh_keys": (False,
        "Not pre-registered as an anchor this run (P-COV is a coverage "
        "change); planted twins pass, anchoring is a Day 5 decision."),
    "rule_cov_webshell": (False,
        "Not pre-registered as an anchor this run (P-COV is a coverage "
        "change); planted twins pass, anchoring is a Day 5 decision."),
    "rule_discovery_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-4 P-DEPTH4 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
    "rule_lateral_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-4 P-DEPTH4 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
    "rule_collection_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-4 P-DEPTH4 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
    "rule_service_install": (False,
        "Not pre-registered as an anchor (PREREG-REAL-3): a risky service "
        "install corroborates; it never opens a case alone."),
    "rule_wmi_subscription": (False,
        "Not pre-registered as an anchor (PREREG-REAL-3): a WMI command or "
        "script consumer corroborates; it never opens a case alone."),
    "rule_credaccess_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-21 P-DEPTH6 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
    "rule_c2_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-8 P-DEPTH5 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
    "rule_impact_cmd": (False,
        "Not pre-registered as an anchor (PREREG-v14-ADDENDUM-4 P-DEPTH4 is "
        "a coverage change: the rule corroborates, it never opens a case "
        "alone); planted twins are measured in the depth4 world."),
}
RULE_ANCHOR_QUALIFYING = frozenset(
    d for d, (q, _r) in RULE_ANCHOR_TWIN_VERDICTS.items() if q)
# REAL-LANL-2: the pivot detector anchors at the channel bar (cfg flag)
PIVOT_ANCHOR_QUALIFYING = frozenset({"pivot_src_fanout"})

# v8 P1 (research B6): root-evidence fields of the LOGGING gap
# measurement, used when the gap itself is the second corroborating
# channel for the ancestry check. The recon component reads
# recon_missing_interior, which is also rule_log_unreferenced's whole
# ancestry: the rule and the gap recon component are two views of the
# same missing records, so they never corroborate each other.
GAP_ROOT_EVIDENCE = frozenset({
    "vol_log_events", "fwd_log_events", "heartbeat_missed",
    "auditd_lost_delta", "seq_gap_max", "tamper_event",
    "log_full_event", "recon_missing_interior", "log_clears",
})


def finding_ancestry(f: Finding) -> frozenset:
    """Root-evidence ancestry of a finding: {(day, field)} over the raw
    DayRecord fields its detector reads (detectors.DETECTOR_ROOT_EVIDENCE).
    Findings on different days read different raw records, so the day is
    part of the ancestry. A finding from a detector with no recorded
    evidence has empty ancestry: it corroborates nothing, which is the
    fail-closed reading (an unmapped detector must be mapped before it
    can anchor or corroborate)."""
    fields = DETECTOR_ROOT_EVIDENCE.get(f.detector_id)
    if not fields:
        return frozenset()
    return frozenset((f.day, field) for field in fields)


def ancestry_disjoint(fa: Finding, fb: Finding) -> bool:
    """B6: two findings corroborate only if their root-evidence
    ancestries are disjoint. Co-derived findings (same raw field on the
    same day) are one observation, not two."""
    return not (finding_ancestry(fa) & finding_ancestry(fb))


def rule_anchor_met(window: list, channels: set, families: set,
                    score: float, privileged: bool, critical: bool,
                    cfg: Config = DEFAULT, gap_day: int | None = None) -> bool:
    """v8 P1 RULE anchor (prereg-v8.md P1, verbatim rule): a non-privileged
    entity may also surface with exactly 2 channels when risk >= the bar,
    2 or more families, and a RULE-family finding at pct 1.0 on a
    non-sequence channel is in the window. Corroboration stays at 2
    independent channels and 2 families, the hard-rule minimum.
    The anchor finding is the signal-bus CORROBORATE at pct 1.0
    (comms-spec 2.7): the bus will carry it, but this predicate evaluates
    it directly here so the rule does not depend on the bus build.
    `gap_day` is the case day when the LOGGING gap contributed the
    logging channel (None otherwise): the gap itself can be the second
    channel's evidence, checked for ancestry against the anchor the same
    way a finding is. With cfg.rule_anchor_ancestry_check False the
    ancestry test is skipped (measurement control only, never shipped)."""
    if not cfg.rule_anchor_enabled:
        return False
    if privileged:
        return False
    bar = cfg.t_critical if critical else cfg.t_surface
    if score < bar:
        return False
    if len(families) < 2 or len(channels) != 2:
        return False
    anchors = [f for f in window
               if ((f.family == "RULE" and f.pct >= 1.0
                    and f.detector_id in RULE_ANCHOR_QUALIFYING)
                   or (getattr(cfg, "pivot_anchor_enabled", False)
                       and f.detector_id in PIVOT_ANCHOR_QUALIFYING
                       and f.pct >= cfg.channel_min_pct))
               and f.channel not in ("seq", "multi")
               and f.channel in channels]
    if not anchors:
        return False
    for a in anchors:
        a_anc = finding_ancestry(a)
        for b in window:
            if b.channel in channels and b.channel != a.channel \
                    and b.pct >= cfg.channel_min_pct:
                if not cfg.rule_anchor_ancestry_check \
                        or ancestry_disjoint(a, b):
                    return True
        # The LOGGING gap as the second channel's evidence.
        if gap_day is not None and "logging" in channels \
                and a.channel != "logging":
            gap_anc = frozenset((gap_day, field)
                                for field in GAP_ROOT_EVIDENCE)
            if not cfg.rule_anchor_ancestry_check or not (a_anc & gap_anc):
                return True
    return False


def should_surface(score: float, families: set, privileged: bool,
                   critical: bool, cfg: Config = DEFAULT,
                   channels: set | None = None, rule_hit: bool = False,
                   gap_exception: bool = False) -> bool:
    n_ch = len(channels) if channels is not None else len(families)
    bar = cfg.t_critical if (privileged or critical) else cfg.t_surface
    if score < bar:
        return False
    # v3: the gap exception is the ONLY waiver of the corroboration rule.
    # A lone RULE hit does not bypass it (rule_hit is kept for audit).
    if gap_exception:
        return True
    return len(families) >= 2 and n_ch >= cfg.min_channels


def find_adjacency_partner(by_user_findings: dict, user: str, day: int,
                           window: int, cfg: Config = DEFAULT):
    """v5 kill-chain adjacency partner lookup. Pure function of (findings,
    day, window, config): no RNG, no wall-clock, no mutation.

    Returns (d1, pair) or (None, None). d1 is the most recent day strictly
    before `day` (within `window` days) carrying a leg 1 finding:
    tactic "Credential Access", pct >= channel_min_pct, channel not in
    NON_CORROBORATING. Ties on the partner day break by smallest
    detector_id. The pair records the CURRENT day's leg 2 tactic:
    a Lateral Movement or Privilege Escalation finding on the current day
    (pct >= channel_min_pct, corroborating channel), Lateral Movement
    preferred when both are present. A gap-only day (no Finding) is never
    a leg in either direction. If the current day carries no leg 2
    finding, there is no chain to complete and the result is (None, None).
    """
    if window <= 0:
        return None, None
    findings = by_user_findings.get(user, [])
    leg2 = [f for f in findings
            if f.day == day and f.pct >= cfg.channel_min_pct
            and f.channel not in NON_CORROBORATING
            and f.tactic in ("Lateral Movement", "Privilege Escalation")]
    if not leg2:
        return None, None
    pair = ("Credential Access->Lateral Movement"
            if any(f.tactic == "Lateral Movement" for f in leg2)
            else "Credential Access->Privilege Escalation")
    leg1 = [f for f in findings
            if day - window <= f.day < day
            and f.tactic == "Credential Access"
            and f.pct >= cfg.channel_min_pct
            and f.channel not in NON_CORROBORATING]
    if not leg1:
        return None, None
    d1 = max(f.day for f in leg1)
    # Tie-break is by smallest detector_id among the partner-day findings;
    # the day is what the link records, so the tie-break only fixes the
    # choice deterministically when several leg 1 detectors fired that day.
    _smallest = min(f.detector_id for f in leg1 if f.day == d1)
    return d1, pair


def _triage_entry_blocked_reason(window: list, rec, score: float,
                                 channels: set, cfg: Config = DEFAULT):
    """v5 triage-queue entry check (gate spec section 4.1). Returns None
    when the entity-day is eligible, else the first failing criterion in
    spec order: channels_not_2, risk_below_bar, no_verified_reason,
    rule_multi_seq_trend, injection, intel, privileged. The caller
    imports reason_code_for / injection_flag from triage.py (deferred
    import: triage.py imports this module, so a top-level import would
    be circular)."""
    from .triage import injection_flag, reason_code_for
    if len(channels) != 2:
        return "channels_not_2"
    if score < cfg.t_surface:
        return "risk_below_bar"
    if reason_code_for(rec) is None:
        return "no_verified_reason"
    if any(f.family in TRIAGE_BLOCKING_FAMILIES for f in window):
        return "rule_multi_seq_trend"
    if injection_flag(rec):
        return "injection"
    if rec.intel_hit:
        return "intel"
    if rec.privileged or rec.critical:
        return "privileged"
    return None


def build_cases(findings_by_entity_day: dict, records_by_key: dict,
                cfg: Config = DEFAULT, gap_by_key: dict | None = None,
                shadow_out: list | None = None, ledger_out: list | None = None,
                triage_out: list | None = None,
                triage_routing_out: dict | None = None) -> list[EntityCase]:
    """Aggregate findings per entity per day; surface + enforce budget.

    gap_by_key (v3): (user, day) -> GapEvent from the LOGGING channel.
    A gap >= the bar adds gap points to the risk score and the "logging"
    corroborating channel; a gap-only entity-day (no detector finding)
    is still a surface candidate. Suppressed (fleet-wide) gaps never
    surface. With cfg.gap_exception OFF the gap is ignored entirely.
    """
    cases: list[EntityCase] = []
    # Index findings by entity once: the window lookup below must not
    # re-scan every finding for every case (that was O(cases x findings)).
    by_user: dict[str, list] = defaultdict(list)
    for (user, _day), fl in findings_by_entity_day.items():
        by_user[user].extend(fl)
    gap_by_key = gap_by_key or {}
    ledger: dict[str, list] = defaultdict(list)  # v4: user -> [(day, channels)]
    # v5: decayed risk carryover state (spec section 5.2, OFF at 0.0):
    # user -> (day, entity_risk score) of the most recent near-miss day.
    # The stored risk is the entity_risk score before that day's own
    # carryover term, so carryover never compounds across days.
    carry: dict[str, tuple] = {}
    # Candidate keys: finding days plus gap days (a gap with no other
    # finding is still a candidate - the silence IS the signal).
    cand_keys = sorted(set(findings_by_entity_day)
                       | {k for k, g in gap_by_key.items()
                          if g.score >= cfg.gap_surface_bar and not g.suppressed})
    for (user, day) in cand_keys:
        findings = findings_by_entity_day.get((user, day), [])
        rec = records_by_key[(user, day)]
        window = [f for f in by_user[user] if day - 1 <= f.day <= day]
        score, families, tactics, channels = entity_risk(window, day, cfg)
        # v5 carryover term, computed before the surface decision. The
        # fraction is frozen 0.0 in v5, so the term is always 0.0 and the
        # behaviour is identical to v4; the hook point and the recording
        # are what ship, not the effect.
        carry_points = 0.0
        carry_from = ""
        if cfg.carryover_fraction != 0.0:
            prev = carry.get(user)
            if prev is not None and prev[0] == day - 1:
                carry_points = cfg.carryover_fraction * prev[1]
                carry_from = f"{user}:{prev[0]}"
        score_undecayed = score
        score += carry_points
        gap = gap_by_key.get((user, day))
        gap_score = 0.0
        gap_exc = False
        gap_expl = ""
        gap_channel_added = False  # v8 P1: the gap contributed "logging"
        if gap is not None and cfg.gap_exception and not gap.suppressed:
            gap_score = gap.score
            gap_expl = gap.explanation_code
            if gap_score >= cfg.gap_surface_bar:
                score += min(GAP_POINTS_CAP, gap_score * GAP_POINTS_PER_SCORE)
                channels = set(channels) | {"logging"}
                gap_channel_added = True
                gap_exc = gap_exception_met(
                    gap_score, window, rec, gap.explanation_code, cfg,
                    gap.components)
        rule_hit = "RULE" in families
        near, link, union = False, "", set()
        # v8 P1: the RULE anchor is evaluated only when the normal gate
        # fails, and only the anchor can surface the day from this branch.
        # An anchor-surfaced day skips the near-miss branch entirely: it
        # is a case, not a near miss. gap_day is passed so the gap itself
        # can serve as the second channel's evidence (ancestry-checked).
        surfaced = should_surface(score, families, rec.privileged,
                                  rec.critical, cfg, channels, rule_hit,
                                  gap_exc)
        anchor = False
        if not surfaced:
            anchor = rule_anchor_met(
                window, channels, families, score, rec.privileged,
                rec.critical, cfg,
                gap_day=day if gap_channel_added else None)
        if not surfaced and not anchor:
            # v5: the not-surfaced branch is partitioned EXACTLY, in this
            # order: (a) triage-queue eligible, (b) near-miss predicate
            # (adjacency first, then union, then shadow), (c) dropped.
            bar = cfg.t_critical if (rec.privileged or rec.critical) else cfg.t_surface
            is_nm = (score >= bar and len(families) >= 2
                     and len(channels) == cfg.min_channels - 1)
            # v5 ledger row (spec 1.5): every entity-day meeting the
            # near-miss predicate gets a row, whether it surfaces or not.
            # A lost day with no ledger row was never a near-miss at all.
            # Interpretation, stated: the row is appended before routing,
            # so a triage-routed day that also meets the predicate still
            # gets a row (promoted False, reason None). In the normal run
            # an attack day cannot be triage-eligible (no verified
            # reason), so this cannot make a real lost day look
            # ledger-captured; the cover world is the only place the two
            # overlap, and gate check 1 never runs on the cover world.
            ledger_row = None
            if is_nm and ledger_out is not None:
                from .triage import reason_code_for
                ledger_row = {
                    "user_id": user, "day": day, "risk": round(score, 6),
                    "channels": sorted(channels), "families": sorted(families),
                    "findings": sorted({f.detector_id for f in window}),
                    "gap_score": gap_score,
                    "reason_code_or_null": reason_code_for(rec),
                    "promoted": False, "promotion_reason": None}
                ledger_out.append(ledger_row)
            # (a) triage fast path first (spec 4.1). A triage-routed day
            # does not enter the in-loop ledger dict and never reaches
            # the union logic.
            if cfg.triage_fast_path_enabled and cfg.auto_clear_enabled:
                blocked = _triage_entry_blocked_reason(
                    window, rec, score, channels, cfg)
                if triage_routing_out is not None and blocked is not None:
                    triage_routing_out[blocked] = \
                        triage_routing_out.get(blocked, 0) + 1
                if blocked is None:
                    if triage_out is not None:
                        triage_out.append(EntityCase(
                            user_id=user, day=day, risk=score,
                            families=families, tactics=tactics,
                            findings=findings, privileged=rec.privileged,
                            critical=rec.critical, channels=channels,
                            window=window, gap_score=gap_score,
                            gap_explanation=gap_expl,
                            carryover_points=carry_points,
                            carryover_from=carry_from, triage_queue=True))
                    if is_nm:
                        carry[user] = (day, score_undecayed)
                    continue
            if not is_nm:
                continue
            carry[user] = (day, score_undecayed)
            ledger[user].append((day, set(channels)))
            # (b1) adjacency first: a kill-chain-ordered cross-tactic
            # pair is stronger evidence than any channel union, so it is
            # checked first and recorded distinctly.
            if cfg.adjacency_window > 0:
                d1, pair = find_adjacency_partner(
                    by_user, user, day, cfg.adjacency_window, cfg)
                if d1 is not None:
                    if ledger_row is not None:
                        ledger_row["promoted"] = True
                        ledger_row["promotion_reason"] = "adjacency"
                    cases.append(EntityCase(
                        user_id=user, day=day, risk=score,
                        families=families, tactics=tactics,
                        findings=findings, privileged=rec.privileged,
                        critical=rec.critical,
                        channels=set(channels) | {ADJACENCY_CHANNEL},
                        window=window, gap_score=gap_score,
                        gap_exception=gap_exc, gap_explanation=gap_expl,
                        adjacency=True, adjacency_link=f"{user}:{d1}",
                        adjacency_pair=pair,
                        carryover_points=carry_points,
                        carryover_from=carry_from))
                    continue
            # (b2) the existing near-miss union, unchanged.
            if cfg.near_miss_window > 0:
                for d0, ch0 in reversed(ledger[user][:-1]):
                    if day - cfg.near_miss_window <= d0 < day and \
                            len(ch0 | channels) >= cfg.min_channels:
                        near, link = True, f"{user}:{d0}"
                        union = ch0 | channels
                        break
            if not near:
                if shadow_out is not None:
                    shadow_out.append(EntityCase(
                        user_id=user, day=day, risk=score, families=families,
                        tactics=tactics, findings=findings,
                        privileged=rec.privileged, critical=rec.critical,
                        channels=channels, window=window, gap_score=gap_score,
                        gap_explanation=gap_expl,
                        carryover_points=carry_points,
                        carryover_from=carry_from))
                continue
            if ledger_row is not None:
                ledger_row["promoted"] = True
                ledger_row["promotion_reason"] = "union"
        else:
            ledger[user].append((day, set(channels)))
        cases.append(EntityCase(
            user_id=user, day=day, risk=score, families=families,
            tactics=tactics, findings=findings,
            privileged=rec.privileged, critical=rec.critical,
            channels=channels, window=window,
            gap_score=gap_score, gap_exception=gap_exc,
            gap_explanation=gap_expl, near_miss=near, near_miss_link=link,
            near_miss_union=union, carryover_points=carry_points,
            carryover_from=carry_from, rule_anchor=anchor))
    # Fixed daily case budget: rank by risk, keep top N per day.
    kept: list[EntityCase] = []
    by_day: dict[int, list] = defaultdict(list)
    for c in cases:
        by_day[c.day].append(c)
    for day, cs in by_day.items():
        # v2: explicit tie-break on user_id - ties in risk no longer depend
        # on insertion order (determinism must not rest on dict order).
        cs.sort(key=lambda c: (-c.risk, c.user_id))
        kept.extend(cs[: cfg.daily_case_budget])
        # REAL-LANL-2: the victims of one pivot (a source host that newly
        # served many accounts that day) are one campaign, not N rival
        # cases; the per-entity budget cut them (measured on LANL dev
        # users: 5 red-team accounts dropped on the campaign day). They
        # are kept; the alert layer groups them and its global daily cap
        # still bounds what a human is shown.
        if getattr(cfg, "pivot_budget_exempt", False):
            kept.extend(c for c in cs[cfg.daily_case_budget:] if "pivot" in c.channels)
    return sorted(kept, key=lambda c: (c.day, -c.risk, c.user_id))
