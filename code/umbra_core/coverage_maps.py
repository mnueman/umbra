"""Coverage maps - frozen value-to-sub-technique maps for the Day 3
coverage detectors (ranks 1-12, research draft section 4, coverage spec).

This module exists so both detectors.py (scoring) and generate.py (variant
injection) read the SAME frozen maps: generate.py cannot import
detectors.py (detectors imports generate for DayRecord/CATEGORIES), so
the maps live here and both modules import them. A map entry is a dict:

  technique: parent technique id (Finding.technique stays the parent)
  sub: sub-technique id (Finding.sub_technique)
  tactics: tactics the hit registers under. A second tactic listed with
      a gate flag fires only when the rank's gate holds (see below).
  weight: finding weight for map hits
  gate: None, or ("e1",) / ("e4",) for the PrivEsc second finding, or
      ("process", {binaries}) for a process-value gate
  tag: "" | "SYNTHETIC" | "WEAK" (modelling debt, see coverage spec C2/C8)

E1 gate (persist maps): the Privilege Escalation second finding fires
only when uac_events > 0 OR elev_process is non-empty OR "privesc" is in
categories the same day. Hard gate, not a score modifier.
E4 gate (api maps): the Privilege Escalation second finding fires only
when off_hours_logons >= 1 OR cloud_api_calls seasonal-z >= 95th pct
the same day (creation without use stays Persistence-only).
"""

from __future__ import annotations

# --- Rank 1: S1 LOLBin / proxy-execution (process -> sub) ---------------
LOLBIN_MAP = {
    # T1218 System Binary Proxy Execution (14)
    "hh.exe": {"technique": "T1218", "sub": "T1218.001", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "control.exe": {"technique": "T1218", "sub": "T1218.002", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "cmstp.exe": {"technique": "T1218", "sub": "T1218.003", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "installutil.exe": {"technique": "T1218", "sub": "T1218.004", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "mshta.exe": {"technique": "T1218", "sub": "T1218.005", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "msiexec.exe": {"technique": "T1218", "sub": "T1218.007", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "odbcconf.exe": {"technique": "T1218", "sub": "T1218.008", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "regasm.exe": {"technique": "T1218", "sub": "T1218.009", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "regsvcs.exe": {"technique": "T1218", "sub": "T1218.009", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "regsvr32.exe": {"technique": "T1218", "sub": "T1218.010", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "rundll32.exe": {"technique": "T1218", "sub": "T1218.011", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "verclsid.exe": {"technique": "T1218", "sub": "T1218.012", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "mavinject.exe": {"technique": "T1218", "sub": "T1218.013", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "mmc.exe": {"technique": "T1218", "sub": "T1218.014", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    # SYNTHETIC: real Electron apps carry app-specific names; the
    # generator emits the literal electron.exe.
    "electron.exe": {"technique": "T1218", "sub": "T1218.015", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": "SYNTHETIC"},
    # T1216 System Script Proxy Execution (2)
    "pubprn.vbs": {"technique": "T1216", "sub": "T1216.001", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "SyncAppvPublishingServer.exe": {"technique": "T1216", "sub": "T1216.002", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    # T1127 Trusted Developer Utilities Proxy Execution (3)
    "msbuild.exe": {"technique": "T1127", "sub": "T1127.001", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    "dfsvc.exe": {"technique": "T1127", "sub": "T1127.002", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": ""},
    # SYNTHETIC: JamPlus build-tool binary name.
    "jamplus.exe": {"technique": "T1127", "sub": "T1127.003", "tactics": ("Stealth",), "weight": 1.5, "gate": None, "tag": "SYNTHETIC"},
}
# T1218.006 does not exist in v19.2 (verified absent from the bundle).

# --- Ranks 2/4/9/10C: persist_artifact maps (artifact -> sub) -----------
# P1 scheduler, P2 autostart, P4 service/script, P3 event-triggered,
# P7 office/extensions (process-gated), S8-C path interception.
# The E1 gate applies to the Privilege Escalation tactic on P1/P2/P3/P4
# entries: ("Persistence", "Privilege Escalation") with gate ("e1",).
_PERS = ("Persistence", "Privilege Escalation")
PERSIST_MAP = {
    # P1 scheduler (4)
    "\\Microsoft\\Windows\\AT\\job_0042": {"technique": "T1053", "sub": "T1053.002", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "/etc/cron.d/evil-sync": {"technique": "T1053", "sub": "T1053.003", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "/etc/systemd/system/evil-sync.timer": {"technique": "T1053", "sub": "T1053.006", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "k8s-cronjob-evil-sync": {"technique": "T1053", "sub": "T1053.007", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    # P2 autostart registry (13). WEAK: a name is not driver-load telemetry.
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\AuthPackage\\evil.dll": {"technique": "T1547", "sub": "T1547.002", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\evil.dll": {"technique": "T1547", "sub": "T1547.003", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\evil.dll": {"technique": "T1547", "sub": "T1547.004", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\Security Packages\\evil.dll": {"technique": "T1547", "sub": "T1547.005", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\evil-driver": {"technique": "T1547", "sub": "T1547.006", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\evil": {"technique": "T1547", "sub": "T1547.007", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LSASS\\evil-driver": {"technique": "T1547", "sub": "T1547.008", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "C:\\Users\\Public\\evil.lnk": {"technique": "T1547", "sub": "T1547.009", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\evil": {"technique": "T1547", "sub": "T1547.010", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\evil": {"technique": "T1547", "sub": "T1547.012", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "WEAK"},
    "~/.config/autostart/evil.desktop": {"technique": "T1547", "sub": "T1547.013", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\evil": {"technique": "T1547", "sub": "T1547.014", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "~/Library/LaunchAgents/com.evil.sync.plist": {"technique": "T1547", "sub": "T1547.015", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    # P4 service/script (7)
    "~/Library/LaunchAgents/com.evil.agent.plist": {"technique": "T1543", "sub": "T1543.001", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "/etc/systemd/system/evil.service": {"technique": "T1543", "sub": "T1543.002", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc": {"technique": "T1543", "sub": "T1543.003", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "/Library/LaunchDaemons/com.evil.daemon.plist": {"technique": "T1543", "sub": "T1543.004", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "k8s-service-evil-sync": {"technique": "T1543", "sub": "T1543.005", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": "SYNTHETIC"},
    "C:\\Users\\Public\\logon-evil.bat": {"technique": "T1037", "sub": "T1037.001", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\evil.lnk": {"technique": "T1037", "sub": "T1037.005", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    # P3 event-triggered execution (12). {user_id} replaced at generation.
    "HKCU\\Software\\Classes\\.txt\\shell\\open\\command": {"technique": "T1546", "sub": "T1546.001", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKCU\\Control Panel\\Desktop\\SCRNSAVE.EXE": {"technique": "T1546", "sub": "T1546.002", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "__EventFilter:evil-filter": {"technique": "T1546", "sub": "T1546.003", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "netsh helper dll evilhelper.dll": {"technique": "T1546", "sub": "T1546.007", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe": {"technique": "T1546", "sub": "T1546.008", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDLLs": {"technique": "T1546", "sub": "T1546.009", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs": {"technique": "T1546", "sub": "T1546.010", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "evil.sdb": {"technique": "T1546", "sub": "T1546.011", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\svchost.exe\\Debugger": {"technique": "T1546", "sub": "T1546.012", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "C:\\Users\\{user_id}\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1": {"technique": "T1546", "sub": "T1546.013", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "HKCU\\Software\\Classes\\CLSID\\{evil-clsid}\\InprocServer32": {"technique": "T1546", "sub": "T1546.015", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    "C:\\Temp\\evil.msi": {"technique": "T1546", "sub": "T1546.016", "tactics": _PERS, "weight": 1.0, "gate": ("e1",), "tag": ""},
    # P7 office/extensions (6). Process gate: the process value is a gate,
    # not independent evidence, so one finding on channel persistence only.
    # Weight 0.9 (secondary): add-in installs are common.
    "C:\\Users\\{user_id}\\AppData\\Roaming\\Microsoft\\Templates\\evil.dotm": {"technique": "T1137", "sub": "T1137.001", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"winword.exe"}), "tag": ""},
    "Outlook form evil-form": {"technique": "T1137", "sub": "T1137.003", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"outlook.exe"}), "tag": ""},
    "Outlook rule evil-rule": {"technique": "T1137", "sub": "T1137.005", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"outlook.exe"}), "tag": ""},
    "add-in evil-addin-id": {"technique": "T1137", "sub": "T1137.006", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"winword.exe", "outlook.exe"}), "tag": ""},
    "extension evil-ext-id": {"technique": "T1176", "sub": "T1176.001", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"chrome.exe"}), "tag": ""},
    "extension evil-vscode-id": {"technique": "T1176", "sub": "T1176.002", "tactics": ("Persistence",), "weight": 0.9, "gate": ("process", {"code.exe"}), "tag": ""},
    # S8-C path interception (3). Stealth registrations only in this build.
    "PATH=C:\\Evil;%PATH%": {"technique": "T1574", "sub": "T1574.007", "tactics": ("Stealth",), "weight": 1.0, "gate": None, "tag": ""},
    "C:\\ProgramData\\evil.dll": {"technique": "T1574", "sub": "T1574.008", "tactics": ("Stealth",), "weight": 1.0, "gate": None, "tag": ""},
    "C:\\Program Files\\Evil Service\\service.exe": {"technique": "T1574", "sub": "T1574.009", "tactics": ("Stealth",), "weight": 1.0, "gate": None, "tag": ""},
}

# --- Ranks 3/11: api_name maps (api value -> sub) ------------------------
# P5 cloud account manipulation, E5 trust modification. T1556 subs are
# Persistence-only. T1548.005 is Privilege Escalation only, gated by E4.
API_MAP = {
    "iam:CreateAccessKey": {"technique": "T1098", "sub": "T1098.001", "tactics": ("Persistence", "Privilege Escalation"), "weight": 1.0, "gate": ("e4",), "tag": ""},
    "exchange:AddMailboxPermission": {"technique": "T1098", "sub": "T1098.002", "tactics": ("Persistence", "Privilege Escalation"), "weight": 1.0, "gate": ("e4",), "tag": "SYNTHETIC"},
    "iam:AttachUserPolicy": {"technique": "T1098", "sub": "T1098.003", "tactics": ("Persistence", "Privilege Escalation"), "weight": 1.0, "gate": ("e4",), "tag": ""},
    "azuread:RegisterDevice": {"technique": "T1098", "sub": "T1098.005", "tactics": ("Persistence", "Privilege Escalation"), "weight": 1.0, "gate": ("e4",), "tag": "SYNTHETIC"},
    "eks:CreateClusterRoleBinding": {"technique": "T1098", "sub": "T1098.006", "tactics": ("Persistence", "Privilege Escalation"), "weight": 1.0, "gate": ("e4",), "tag": "SYNTHETIC"},
    "iam:DeleteVirtualMFADevice": {"technique": "T1556", "sub": "T1556.006", "tactics": ("Persistence",), "weight": 1.0, "gate": None, "tag": ""},
    "azuread:UpdateFederationSettings": {"technique": "T1556", "sub": "T1556.007", "tactics": ("Persistence",), "weight": 1.0, "gate": None, "tag": "SYNTHETIC"},
    "azuread:UpdateConditionalAccessPolicy": {"technique": "T1556", "sub": "T1556.009", "tactics": ("Persistence",), "weight": 1.0, "gate": None, "tag": "SYNTHETIC"},
    # T1078.004 also registers under Stealth (rank 12); the Stealth
    # finding is unconditional, the PrivEsc finding is E4-gated.
    "sts:AssumeRole": {"technique": "T1078", "sub": "T1078.004", "tactics": ("Persistence", "Privilege Escalation", "Stealth"), "weight": 1.0, "gate": ("e4",), "tag": ""},
    "sts:GetSessionToken": {"technique": "T1548", "sub": "T1548.005", "tactics": ("Privilege Escalation",), "weight": 1.0, "gate": ("e4",), "tag": ""},
    # E5 trust modification (rank 11). No use gate beyond the map hit.
    "azuread:UpdateFederationTrust": {"technique": "T1484", "sub": "T1484.002", "tactics": ("Privilege Escalation",), "weight": 1.0, "gate": None, "tag": "SYNTHETIC"},
    "iam:UpdateSAMLProvider": {"technique": "T1484", "sub": "T1484.002", "tactics": ("Privilege Escalation",), "weight": 1.0, "gate": None, "tag": ""},
}

# --- Rank 5: elev_process map (elev value -> sub) ------------------------
ELEV_MAP = {
    "chmod": {"technique": "T1548", "sub": "T1548.001", "tactics": ("Privilege Escalation",), "weight": 1.0, "gate": None, "tag": ""},
    "sudo": {"technique": "T1548", "sub": "T1548.003", "tactics": ("Privilege Escalation",), "weight": 1.0, "gate": None, "tag": ""},
}

# --- Rank 6: S3 masquerade ----------------------------------------------
# Near-miss vendor task names (T1036.004, channel persistence).
MASQUERADE_TASK_NAMES = {
    "GoogleUpdateTaskMachineUB",
    "OneDrive Standalone Update Taskk",
    "Adobe Acrobat Update Taskk",
    "MicrosoftEdgeUpdateTaskMachineCoree",
}
# Near-miss spellings for T1036.003 (reference set in detectors.py).
MASQUERADE_NEAR_MISS = {"svch0st.exe", "scvhost.exe", "expl0rer.exe"}
MASQUERADE_KNOWN_BINARIES = {
    "svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe",
    "smss.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
}
MASQUERADE_LOCATION_BINARIES = {"svchost.exe", "lsass.exe", "csrss.exe", "smss.exe"}
MASQUERADE_DOUBLE_EXT_RE = r"\.(pdf|doc|docx|txt|jpg|png)\.exe$"
MASQUERADE_FILETYPE_SUFFIXES = (".txt", ".pdf", ".jpg")
ACCESSIBILITY_BINARIES = {"sethc.exe", "utilman.exe", "magnify.exe",
                          "narrator.exe", "osk.exe"}

# --- Rank 8: S2 cmdline obfuscation --------------------------------------
OBFUSCATION_TOKENS = ("^", "`", "${", "-enc", "FromBase64String", "IEX",
                      "Invoke-Expression", "certutil -decode", "-e ", "bypass")
COMPILE_BINARIES = {"csc.exe", "vbc.exe"}
