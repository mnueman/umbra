"""v10 (Claude, Day 4 3 PM continuation): Impair Defenses (TA0112,
"Defense Impairment" in STIX) depth, PREREG-v10.md R2.

Why this tactic. After v9, Impair Defenses is the weakest agent by pairs:
1 of 38 (T1685.005 only). Muse's Day 4 list names it with Execution and
Credential Access as the three biggest pair gaps; v9 did the other two.

Which subs, and how they were checked. The 12 subs below are listed on
the live TA0112 tactic page (attack.mitre.org/tactics/TA0112, read this
run) AND, for every T1685/T1686 entry, reached from a v18 ID through the
v19.2 bundle's revoked-by map in attack_ids.json (T1562.002 -> T1685.001,
.008 -> T1685.002, .011 -> T1685.003, .012 -> T1685.004, T1070.002 ->
T1685.006, .007 -> T1686.001, .013 -> T1686.002). T1222, T1553 and T1556
are long-standing techniques also listed under TA0112 on the live page.
T1686.003 (Windows Host Firewall) is on the live page but is NOT in the
pinned v19.2 revoked-by map, so it is left out until the bundle is
re-checked (same discipline as Muse's T1562.002 re-check item).

What a detector is. One RULE detector, rule_impair_defense, exec channel
(it reads the process command line, like v9's rule_interp_exec, so it
never corroborates those). Each sub has 3 exploit variants (4 for two
subs), each a frozen regex over the normalised command line (carets and
double quotes removed, as cmd.exe does). Pattern sources: SigmaHQ
process_creation rules (wevtutil/auditpol/sc eventlog tampering,
Defender notification policy, icacls/takeown, certutil -addstore root,
LSA Notification Packages), Atomic Red Team T1562.x / T1070.002 /
T1222.x / T1553.004 / T1556.002 tests, Elastic and Splunk rule names in
the research note, and the cloud CLI forms documented by AWS, Azure and
GCP. No vendor or employer content.

NEW versus v9: planted benign twins. v9's twin test was vacuous (the
generator never writes a benign command line that could match). Here the
depth world ALSO plants sanctioned admin forms of each sub on clean
entities (raising Security log size, auditctl -l, a managed-path
corporate root CA, journal retention vacuum, a scoped security-group
rule, a service-account read ACL, ...). Each twin is the legitimate act
closest to the attack, so a pattern that is too broad fails here, not in
production. Planted twins are benign days (known_bad False).

Claim rule (prereg R2, stricter than v9, adopts C3): fired >= 1 variant
day AND >= 1 variant day surfaces within lag 2 with a rule_impair_defense
finding for that sub in the case window (C3 leg) AND 0 benign fires in
all 6 worlds including the planted twins AND >= 1 planted twin for the
sub.

Honest limits (tags per variant):
  SYNTHETIC: the depth world writes the literal; real twin rates unknown.
  LOCATION: the rule separates attack from twin by path (temp, public,
      downloads, a share). An attacker who stages from a managed path
      evades it; that evasion is measured in evasion_table().
  CLOUD: the real evidence is the cloud audit event (CloudTrail
      StopLogging, Azure activity log, GCP admin activity), not a CLI
      command line; a console or SDK call has no command line at all.
"""

from __future__ import annotations

import random
import re
from dataclasses import replace

IMPAIR_SEED_OFFSET = 5400
IMPAIR_SALT = 0x7F4A7C15  # dedicated stream, distinct from exec_cred's

_P = r"(\\users\\|\\temp\\|\\appdata\\|\\programdata\\|\\downloads\\|/tmp/|/users/shared/|/private/var/)"

# sub -> list of (variant_id, cmdline, regex, tag)
IMPAIR_VARIANTS = {
    "T1685.001": [
        ("wevtutil_disable_channel", "wevtutil.exe sl Security /e:false",
         r"^wevtutil(\.exe)?\b.*\bsl\b.*/e(nabled)?:false\b", ""),
        ("auditpol_clear", "auditpol.exe /clear /y",
         r"^auditpol(\.exe)?\b.*(/clear|/remove|/success:disable|/failure:disable)\b", ""),
        ("eventlog_service_disable", "sc.exe config EventLog start= disabled",
         r"^(sc|net)(\.exe)?\s+(config|stop)\s+eventlog\b", ""),
        ("ps_eventlog_service_disabled", "powershell.exe Set-Service EventLog -StartupType Disabled",
         r"\bset-service\b.*\beventlog\b.*\bdisabled\b", ""),
        ("etw_session_stop", "logman.exe stop EventLog-Security -ets",
         r"^logman(\.exe)?\b.*\b(stop|delete|update)\b.*\beventlog-", ""),
        # REAL-2 F9 (OTRF dev diagnosis): long form and log redirection,
        # service stop, command-line auditing off, MiniNt (logging off at boot)
        ("wevtutil_setlog_redirect", "wevtutil.exe set-log Security /lfn:C:\\Windows\\Temp\\s.evtx",
         r"^wevtutil(\.exe)?\b.*\b(sl|set-log)\b.*(/e(nabled)?:false|/lfn:|/logfilename:)", ""),
        ("ps_stop_eventlog_service", "powershell.exe Stop-Service -Name EventLog -Force",
         r"\bstop-service\b.*\beventlog\b", ""),
        ("reg_cmdline_auditing_off",
         "reg.exe add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit "
         "/v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 0 /f",
         r"^reg(\.exe)?\b.*\badd\b.*\bProcessCreationIncludeCmdLine_Enabled\b.*/d\s+0\b", ""),
        ("reg_minint_key", "reg.exe add HKLM\\SYSTEM\\CurrentControlSet\\Control\\MiniNt /f",
         r"^reg(\.exe)?\b.*\badd\b.*\\Control\\MiniNt\b", ""),
    ],
    "T1685.002": [
        ("aws_stop_logging", "aws cloudtrail stop-logging --name org-trail",
         r"^aws\b.*\bcloudtrail\s+(stop-logging|delete-trail)\b|\bclient\(\s*['\"]cloudtrail['\"]\s*\)\.(stop_logging|delete_trail)\b", "CLOUD"),
        ("aws_selectors_readonly", "aws cloudtrail put-event-selectors --trail-name org-trail --event-selectors ReadWriteType=ReadOnly",
         r"^aws\b.*\bcloudtrail\s+put-event-selectors\b.*(readwritetype=readonly|includemanagementevents=false)", "CLOUD"),
        ("az_diag_delete", "az monitor diagnostic-settings delete --name sec-diag --resource /subscriptions/0000/providers/x",
         r"^az\b.*\bmonitor\s+diagnostic-settings\s+delete\b", "CLOUD"),
        ("gcloud_sink_delete", "gcloud logging sinks delete org-audit-sink",
         r"^gcloud\b.*\blogging\s+sinks\s+(delete\b|update\b.*--disabled)", "CLOUD"),
    ],
    "T1685.003": [
        ("defender_notifications_off", "reg.exe add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender Security Center\\Notifications /v DisableNotifications /t REG_DWORD /d 1 /f",
         r"^reg(\.exe)?\s+add\b.*defender security center.*disable(enhanced)?notifications\b.*/d\s+1\b", ""),
        ("defender_ui_lockdown", "reg.exe add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\UX Configuration /v UILockdown /t REG_DWORD /d 1 /f",
         r"^reg(\.exe)?\s+add\b.*ux configuration.*\builockdown\b.*/d\s+1\b", ""),
        ("kill_security_systray", "taskkill.exe /f /im SecurityHealthSystray.exe",
         r"^taskkill(\.exe)?\b.*/im\s+securityhealthsystray\.exe\b", ""),
    ],
    "T1685.004": [
        ("auditctl_disable", "auditctl -e 0",
         r"^auditctl\b.*\s-e\s*0\b", ""),
        ("auditctl_delete_rules", "auditctl -D",
         r"^auditctl\b.*\s-d\b", ""),
        ("auditd_stop", "systemctl stop auditd",
         r"^(systemctl\s+(stop|disable|mask|kill)\s+auditd\b|service\s+auditd\s+stop\b|chkconfig\s+auditd\s+off\b|update-rc\.d\s+auditd\s+(remove|disable)\b|(kill|pkill|killall)\b.*\bauditd\b)", ""),
    ],
    "T1685.006": [
        ("truncate_authlog", "truncate -s 0 /var/log/auth.log",
         r"^(truncate|shred)\b.*\s/var/log/", ""),
        ("rm_login_records", "rm -rf /var/log/wtmp /var/log/btmp /var/log/secure",
         r"^rm\s+(\S+\s+)*(-\w*f\w*|--force)\s.*/var/log/(secure|auth\.log|wtmp|btmp|lastlog|syslog|messages|audit)", ""),
        ("journal_vacuum_all", "journalctl --vacuum-time=1s",
         r"^journalctl\b.*--vacuum-(time=1s\b|size=1k?\b|files=1\b)", ""),
    ],
    "T1686.001": [
        ("aws_sg_open_world", "aws ec2 authorize-security-group-ingress --group-id sg-0a1b2c --protocol -1 --cidr 0.0.0.0/0",
         r"^aws\b.*\bec2\s+authorize-security-group-ingress\b.*0\.0\.0\.0/0", "CLOUD"),
        ("az_nsg_allow_any", "az network nsg rule create --nsg-name prod-nsg -n allow_all --priority 100 --source-address-prefixes * --destination-port-ranges * --access Allow",
         r"^az\b.*\bnetwork\s+nsg\s+rule\s+(create|update)\b.*--source-address-prefixes\s+(\*|0\.0\.0\.0/0|internet)(\s|$).*--access\s+allow\b", "CLOUD"),
        ("gcloud_fw_open_world", "gcloud compute firewall-rules create allow-all --allow all --source-ranges 0.0.0.0/0",
         r"^gcloud\b.*\bcompute\s+firewall-rules\s+(create|update)\b.*--source-ranges[= ]0\.0\.0\.0/0", "CLOUD"),
    ],
    "T1686.002": [
        ("ios_remove_acl", "ssh-cli interface Gi0/1 ; no ip access-group EDGE-IN in",
         r"\bno\s+ip\s+access-group\b", "SYNTHETIC"),
        ("asa_permit_any_any", "ssh-cli access-list OUTSIDE extended permit ip any any",
         r"\baccess-list\b.*\bpermit\s+ip\s+any\s+any\b", "SYNTHETIC"),
        ("panos_disable_rule", "ssh-cli set rulebase security rules block-tor disabled yes",
         r"\bset\s+rulebase\s+security\s+rules\b.*\bdisabled\s+yes\b", "SYNTHETIC"),
    ],
    "T1222.001": [
        ("icacls_everyone_full", "icacls.exe C:\\Windows\\System32\\drivers\\etc\\hosts /grant Everyone:F",
         r"^icacls(\.exe)?\b.*/grant(:r)?\s+(everyone|\*s-1-1-0|builtin\\users|users|authenticated users):\S*\bf\b", ""),
        ("takeown_system32", "takeown.exe /f C:\\Windows\\System32\\sethc.exe",
         r"^takeown(\.exe)?\b.*/f\s+\S*\\windows\\system32\\", ""),
        ("cacls_everyone_full", "cacls.exe C:\\ProgramData\\SecAgent /e /g everyone:f",
         r"^cacls(\.exe)?\b.*/g\s+everyone:f\b", ""),
    ],
    "T1222.002": [
        ("chmod_world_writable_etc", "chmod 777 /etc/sudoers",
         r"^chmod\s+(-\w+\s+)*(777|666|a\+rwx|o\+w)\s+/(etc|usr/bin|usr/sbin|bin|sbin)/", ""),
        ("chattr_unlock", "chattr -i /etc/ld.so.preload",
         r"^chattr\s+-[aie]+\s+/(etc|var/log|usr|bin|sbin|root)/", ""),
        ("setuid_shell", "chmod u+s /bin/bash",
         r"^chmod\s+(u\+s|\+s|4[0-7]{3})\s+/(usr/)?bin/(ba|da|z|k)?sh\b", ""),
    ],
    "T1553.004": [
        ("certutil_root_from_user_path", "certutil.exe -addstore -f Root C:\\Users\\Public\\ca.cer",
         r"^certutil(\.exe)?\b.*-addstore\b.*\broot\b.*" + _P, "LOCATION"),
        ("ps_import_root_from_user_path", "powershell.exe Import-Certificate -FilePath C:\\Users\\Public\\r.cer -CertStoreLocation Cert:\\LocalMachine\\Root",
         r"import-certificate\b.*" + _P + r".*cert:\\(localmachine|currentuser)\\root\b", "LOCATION"),
        ("macos_trust_root_tmp", "security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /tmp/ca.pem",
         r"^security\b.*\badd-trusted-cert\b.*\btrustroot\b.*" + _P, "LOCATION"),
    ],
    "T1553.005": [
        ("unblock_container_user_path", "powershell.exe Unblock-File -Path C:\\Users\\Public\\inv.iso",
         r"\bunblock-file\b.*" + _P + r".*\.(iso|img|vhdx?|lnk|hta|js)\b", "LOCATION"),
        ("streams_delete_ads", "streams64.exe -d C:\\Users\\kim\\Downloads\\a.iso",
         r"^streams(64)?(\.exe)?\b.*\s-d\b.*\.(iso|img|vhdx?)\b", ""),
        ("mount_downloaded_iso", "powershell.exe Mount-DiskImage -ImagePath C:\\Users\\kim\\Downloads\\invoice.iso",
         r"\bmount-diskimage\b.*\\downloads\\\S*\.(iso|img|vhdx?)\b", "LOCATION"),
    ],
    "T1556.002": [
        ("reg_notification_packages", "reg.exe add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v \"Notification Packages\" /t REG_MULTI_SZ /d scecli\\0pwflt /f",
         r"^reg(\.exe)?\s+add\b.*\\control\\lsa\b.*notification packages", ""),
        ("ps_set_notification_packages", "powershell.exe Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name 'Notification Packages' -Value scecli,pwflt",
         r"\bset-itemproperty\b.*\\control\\lsa\b.*notification packages", ""),
        ("filter_dll_drop", "cmd.exe /c copy C:\\Users\\Public\\pwflt.dll C:\\Windows\\System32\\pwflt.dll",
         r"\bcopy\b.*\.dll\b.*\\windows\\system32\\\w*(pw|pass|filter|flt)\w*\.dll\b", "SYNTHETIC"),
    ],
}

# sub -> sanctioned admin twins (must NOT fire). Each is the legitimate
# act closest to the attack.
IMPAIR_TWINS = {
    "T1685.001": ["wevtutil.exe sl Security /ms:1073741824",
                  "auditpol.exe /get /category:*",
                  "wevtutil.exe gl Security",
                  "powershell.exe Get-Service -Name EventLog",
                  "powershell.exe Start-Service -Name EventLog",
                  "reg.exe query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit "
                  "/v ProcessCreationIncludeCmdLine_Enabled"],
    "T1685.002": ["aws cloudtrail describe-trails",
                  "python3 -c import boto3;boto3.client('cloudtrail').describe_trails()",
                  "aws cloudtrail start-logging --name org-trail"],
    "T1685.003": ["reg.exe query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender Security Center\\Notifications\""],
    "T1685.004": ["auditctl -l",
                  "auditctl -w /etc/passwd -p wa -k identity",
                  "systemctl status auditd",
                  "pidof auditd"],
    "T1685.006": ["journalctl --vacuum-time=30d",
                  "rm -f /var/log/app/debug.log.3.gz",
                  "logrotate -f /etc/logrotate.conf"],
    "T1686.001": ["aws ec2 authorize-security-group-ingress --group-id sg-0a1b2c --protocol tcp --port 443 --cidr 10.20.0.0/16"],
    "T1686.002": ["ssh-cli show access-lists",
                  "ssh-cli access-list OUTSIDE extended permit tcp any host 10.0.0.5 eq 443"],
    "T1222.001": ["icacls.exe D:\\Shares\\Finance /grant svc_backup:(OI)(CI)R",
                  "takeown.exe /f D:\\Shares\\old_user /r"],
    "T1222.002": ["chmod 755 /opt/app/bin/run.sh",
                  "chattr +i /etc/resolv.conf"],
    "T1553.004": ["certutil.exe -addstore root \\\\pki.corp.example\\certs\\CorpRootCA.cer",
                  "security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /Library/Managed/corp-root.pem"],
    "T1553.005": ["powershell.exe Unblock-File -Path C:\\Tools\\SysinternalsSuite\\procmon.exe",
                  "powershell.exe Mount-DiskImage -ImagePath \\\\fs01\\it\\win11_23h2.iso"],
    "T1556.002": ["reg.exe query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v \"Notification Packages\""],
}

TACTIC_OF_IMPAIR = {s: "Impair Defenses" for s in IMPAIR_VARIANTS}
IMPAIR_SUBS = tuple(sorted(IMPAIR_VARIANTS))
_FLAGS = re.IGNORECASE


def normalise(cmdline: str) -> str:
    return cmdline.replace("^", "").replace('"', "")


def _compile(table: dict) -> list:
    out = []
    for sub in sorted(table):
        for vid, _cmd, rx, tag in sorted(table[sub], key=lambda v: v[0]):
            out.append((sub, vid, re.compile(rx, _FLAGS), tag))
    return out


IMPAIR_RULES = _compile(IMPAIR_VARIANTS)


def _impair_views(cmdline: str, decode: bool = True) -> list[str]:
    """impair's own normalise (carets and quotes removed) applied to every
    shared view (v14 P-CMDNORM: adds bare argv0 and decoded -enc)."""
    from .cmdline import cmdline_views
    return sorted({normalise(v) for v in cmdline_views(cmdline, decode)})


def impair_subs(rec) -> list[str]:
    if not rec.cmdline:
        return []
    views = _impair_views(rec.cmdline)
    return sorted({sub for sub, _v, rx, _t in IMPAIR_RULES
                   if any(rx.search(s) for s in views)})


def impair_match(cmdline: str, decode: bool = True) -> list[str]:
    """Subs whose impair patterns match (the rec-free form of impair_subs)."""
    if not cmdline:
        return []
    views = _impair_views(cmdline, decode)
    return sorted({sub for sub, _v, rx, _t in IMPAIR_RULES
                   if any(rx.search(s) for s in views)})


def impair_variant(cmdline: str) -> list[str]:
    views = _impair_views(cmdline)
    return sorted(f"{sub}:{vid}" for sub, vid, rx, _t in IMPAIR_RULES
                  if any(rx.search(s) for s in views))


def variant_rows() -> list[tuple]:
    rows = []
    for sub in sorted(IMPAIR_VARIANTS):
        for vid, cmd, _rx, tag in sorted(IMPAIR_VARIANTS[sub], key=lambda v: v[0]):
            rows.append((sub, vid, cmd, tag))
    return rows
