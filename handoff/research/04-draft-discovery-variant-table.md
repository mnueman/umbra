# Subagent: Draft Discovery variant table

Source: agent-a4362e30d427523ee.jsonl

## Task given to the subagent (verbatim)

You are drafting detection CONTENT (a Python data file) for a deterministic security anomaly-detection library. Defensive work: these are command-line patterns a SOC uses to detect attacker activity, based only on public detection content (SigmaHQ process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure examples, public DFIR reports). No employer or confidential content.

Tactic: Discovery (TA0007). Allowed sub-techniques (MITRE ATT&CK, current): T1087.001 Local Account, T1087.002 Domain Account, T1087.003 Email Account, T1087.004 Cloud Account, T1069.001 Local Groups, T1069.002 Domain Groups, T1069.003 Cloud Groups, T1518.001 Security Software Discovery, T1518.002 Backup Software Discovery, T1614.001 System Language Discovery, T1016.001 Internet Connection Discovery, T1016.002 Wi-Fi Discovery, T1497.001 System Checks, T1497.002 User Activity Based Checks, T1497.003 Time Based Checks. Use ONLY these IDs.

Write the file C:\Users\okori\umbra\tools_local\depth4_discovery.py containing exactly three module-level dicts (pure literals, no imports needed except none):

VARIANTS = {"T1087.001": [(variant_id, cmdline, regex, tag), ...], ...}
TWINS = {"T1087.001": [(twin_id, cmdline, note), ...], ...}
SKIPPED = {"T1497.002": "reason", ...}

Rules:
1. A detector sees ONE process command line string per entity-day. The first whitespace token is the executable (e.g. "net.exe", "powershell.exe", "bash", "aws"); the record's process name is cmdline.split()[0]. Write commands as an attacker would run them (Windows, Linux, macOS, cloud CLIs all fine).
2. Each claimed sub gets 2 or 3 VARIANTS (distinct real exploit/tool forms) and at least 1 TWIN (the closest LEGITIMATE admin/user action that must NOT fire, e.g. looking up one named user vs enumerating all users; checking one service status vs enumerating security products).
3. regex: applied with re.search(regex, cmdline, re.IGNORECASE). Anchor on the executable where possible (e.g. r"^net(1)?(\.exe)?\s+user\s+/domain\s*$"). Each variant's regex must match its own cmdline. NO twin of ANY sub may match ANY regex in the file. Prefer that a variant of sub X does not match regexes of sub Y (report any cross-matches).
4. A rule must not fire on the benign synthetic baseline, whose command lines are exactly of the form "<process> --user u123" for processes like notepad.exe, chrome.exe, outlook.exe, excel.exe, powershell.exe, cmd.exe, svchost.exe, explorer.exe, teams.exe, code.exe, python.exe, ssh, bash. Check that none of your regexes match e.g. "powershell.exe --user u001", "cmd.exe --user u042", "bash --user u007", "ssh --user u100".
5. Only network literals from RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x.x.x; hostnames like corp.example, dc01.corp.example. No real company or product-customer names (tool names like Rubeus, AdFind, Seatbelt, SharpHound are fine).
6. tag: "" when the variant is real public tool or LOLBin syntax; "SYNTHETIC" when you invented paths/arguments beyond public syntax.
7. Skip a sub (put it in SKIPPED with a one-line reason) if it cannot be seen in a single process command line with a specific, low-false-positive pattern. Do not force weak rules. Be stingy: discovery commands are common admin activity, so a rule must target the ENUMERATION form attackers use.

Before finishing, self-check with this command (Windows machine, Git Bash available):
C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python -I -c "import re,runpy; d=runpy.run_path(r'C:\Users\okori\umbra\tools_local\depth4_discovery.py'); V,T=d['VARIANTS'],d['TWINS']; rx=[(s,re.compile(r,re.I)) for s,vs in V.items() for _,_,r,_ in vs]; bad=[(s,v) for s,vs in V.items() for v,c,r,_ in vs if not re.search(r,c,re.I)]; tw=[(s,t,s2) for s,ts in T.items() for t,c,_ in ts for s2,r in rx if r.search(c)]; base=[(s2,p) for p in ['powershell.exe','cmd.exe','bash','ssh','net.exe','python.exe','aws','az','reg.exe','wmic.exe','netsh.exe','ping.exe','curl'] for s2,r in rx if r.search(p+' --user u001')]; cross=sorted({(s,s2) for s,vs in V.items() for v,c,_,_ in vs for s2,r in rx if s2!=s and r.search(c)}); print('variants not matching own regex',bad); print('twin hits',tw); print('baseline hits',base); print('cross',cross); print('subs',len(V),'variants',sum(map(len,V.values())),'twins',sum(map(len,T.values())),'missing twins',[s for s in V if not T.get(s)])"
All of "variants not matching own regex", "twin hits", "baseline hits" and "missing twins" must be empty. Iterate until they are.

Final report (short): the self-check output, the list of claimed subs with variant counts, SKIPPED with reasons, and any cross-matches. Do not modify any other file.

## Final report (verbatim)

I wrote C:\Users\okori\umbra\tools_local\depth4_discovery.py. It has three pure-literal dicts (VARIANTS, TWINS, SKIPPED) and imports nothing. The self-check passed on the first run with all required lists empty. I did not touch any other file.

Self-check output:
```
variants not matching own regex []
twin hits []
baseline hits []
cross []
subs 12 variants 33 twins 25 missing twins []
```

**Claimed subs (variant count, then what the variants cover):**
- **T1087.001 (3):** bare `net user`; `Get-LocalUser` piped or with no arguments; `wmic useraccount get`.
- **T1087.002 (3):** `net user /domain`; AdFind with `objectcategory=person`; `Get-ADUser -Filter *`.
- **T1087.003 (2):** MailSniper `Get-GlobalAddressList`; `Get-Mailbox -ResultSize Unlimited`.
- **T1087.004 (3):** `aws iam list-users`; `az ad user list`; `Get-AzureADUser -All $true`.
- **T1069.001 (3):** bare `net localgroup`; `net localgroup administrators`; bare `Get-LocalGroup`.
- **T1069.002 (3):** `net group /domain`; `net group "Domain Admins" /domain`; AdFind with `objectcategory=group`.
- **T1069.003 (3):** `aws iam list-groups`; `az ad group list`; `Get-AzureADGroup -All $true`.
- **T1518.001 (3):** wmic querying SecurityCenter2 AntiVirusProduct; the same query through PowerShell `Get-CimInstance`; `Seatbelt.exe AntiVirus`.
- **T1518.002 (2, both tagged SYNTHETIC):**
  - a PowerShell `Get-Service` filter that sweeps several backup vendors at once (Veeam, Backup Exec, Acronis, Commvault);
  - `wmic product where name like '%Veeam%'`.
- **T1614.001 (2):** `reg query` of the `Nls\Language` key; `dism /online /get-intl`.
- **T1016.002 (3):** `netsh wlan show profiles`; `netsh wlan show profile ... key=clear`; `sudo grep -r '^psk='` over the NetworkManager connection files.
- **T1497.001 (3):** `dmidecode` piped to a grep for VM vendors; `dmesg` piped to a grep for hypervisor names; a PowerShell check of the `Win32_ComputerSystem` model against VM names (tagged SYNTHETIC).

Each claimed sub has 1 to 3 twins, all legitimate single-object lookups or admin actions. Examples are `net user jdoe /domain`, `aws iam list-groups-for-user`, `sc query WinDefend` and `netsh wlan show interfaces`. None of the twins matches any regex in the file.

**SKIPPED:**
- **T1016.001:** Connectivity checks (ping, curl or `Test-NetConnection` to an external host) look the same as benign use. A specific rule would need the names of real public-IP lookup services, which the rules don't allow.
- **T1497.002:** User-activity checks such as mouse clicks, mouse movement or recent files are made through in-process API calls and never appear in a command line.
- **T1497.003:** Time-based evasion uses in-process sleep and timer APIs. Command-line delays such as `timeout` or pinging loopback are everywhere in benign scripts.

**Cross-matches:** none.
