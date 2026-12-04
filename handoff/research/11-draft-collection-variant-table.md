# Subagent: Draft Collection variant table

Source: agent-af3bd0bb830483810.jsonl

## Task given to the subagent (verbatim)

You are drafting detection CONTENT (a Python data file) for a deterministic security anomaly-detection library. Defensive work: these are command-line patterns a SOC uses to detect attacker activity, based only on public detection content (SigmaHQ process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure examples, public DFIR reports). No employer or confidential content.

Tactic: Collection (TA0009). Allowed sub-techniques (MITRE ATT&CK, current): T1557.001 Name Resolution Poisoning and SMB Relay, T1557.002 ARP Cache Poisoning, T1557.003 DHCP Spoofing, T1557.004 Evil Twin, T1560.001 Archive via Utility, T1560.002 Archive via Library, T1560.003 Archive via Custom Method, T1602.001 SNMP (MIB Dump), T1602.002 Network Device Configuration Dump, T1213.001 Confluence, T1213.002 Sharepoint, T1213.003 Code Repositories, T1213.004 Customer Relationship Management Software, T1213.005 Messaging Applications, T1213.006 Databases, T1074.001 Local Data Staging, T1074.002 Remote Data Staging, T1114.001 Local Email Collection, T1114.002 Remote Email Collection, T1114.003 Email Forwarding Rule, T1056.001 Keylogging, T1056.002 GUI Input Capture, T1056.003 Web Portal Capture, T1056.004 Credential API Hooking. Use ONLY these IDs.

Write the file C:\Users\okori\umbra\tools_local\depth4_collection.py containing exactly three module-level dicts (pure literals):

VARIANTS = {"T1560.001": [(variant_id, cmdline, regex, tag), ...], ...}
TWINS = {"T1560.001": [(twin_id, cmdline, note), ...], ...}
SKIPPED = {"T1056.003": "reason", ...}

Rules:
1. A detector sees ONE process command line string per entity-day. The first whitespace token is the executable (e.g. "7z.exe", "rar.exe", "powershell.exe", "python3", "snmpwalk", "mysqldump", "Responder.py" or "python3"); the record's process name is cmdline.split()[0]. Write commands as an attacker would run them.
2. Each claimed sub gets 2 or 3 VARIANTS (distinct real tool forms) and at least 1 TWIN (closest LEGITIMATE action that must NOT fire: e.g. a user zipping one folder without a password vs password-protected archive of a staging dir; a DBA's scoped mysqldump of one database vs --all-databases dump to a temp path; an Exchange admin's Get-InboxRule vs New-InboxRule with ForwardTo an external address).
3. regex: applied with re.search(regex, cmdline, re.IGNORECASE). Anchor on the executable where possible. Each variant's regex must match its own cmdline. NO twin of ANY sub may match ANY regex in the file. Prefer that a variant of sub X does not match regexes of sub Y (report cross-matches).
4. A rule must not fire on the benign synthetic baseline, whose command lines are exactly "<process> --user u123" for processes like notepad.exe, chrome.exe, outlook.exe, excel.exe, powershell.exe, cmd.exe, 7z.exe, python.exe, bash, git.
5. Only network literals from RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x.x.x; hostnames/domains like corp.example, example.net. No real company names (tool names like Responder, Inveigh, ettercap, bettercap, rclone, snmpwalk are fine).
6. tag: "" for real public tool/LOLBin syntax; "SYNTHETIC" when you invented paths/arguments beyond public syntax.
7. Skip a sub (SKIPPED with a one-line reason) if it cannot be seen in a single process command line with a specific, low-false-positive pattern (e.g. API hooking and web portal capture are in-process, not command lines; CRM collection is web-API traffic). Do not force weak rules.

Before finishing, self-check with this command (Windows machine, Git Bash available):
C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python -I -c "import re,runpy; d=runpy.run_path(r'C:\Users\okori\umbra\tools_local\depth4_collection.py'); V,T=d['VARIANTS'],d['TWINS']; rx=[(s,re.compile(r,re.I)) for s,vs in V.items() for _,_,r,_ in vs]; bad=[(s,v) for s,vs in V.items() for v,c,r,_ in vs if not re.search(r,c,re.I)]; tw=[(s,t,s2) for s,ts in T.items() for t,c,_ in ts for s2,r in rx if r.search(c)]; base=[(s2,p) for p in ['powershell.exe','cmd.exe','bash','7z.exe','rar.exe','python.exe','python3','git','mysqldump','robocopy.exe','xcopy.exe','curl'] for s2,r in rx if r.search(p+' --user u001')]; cross=sorted({(s,s2) for s,vs in V.items() for v,c,_,_ in vs for s2,r in rx if s2!=s and r.search(c)}); print('variants not matching own regex',bad); print('twin hits',tw); print('baseline hits',base); print('cross',cross); print('subs',len(V),'variants',sum(map(len,V.values())),'twins',sum(map(len,T.values())),'missing twins',[s for s in V if not T.get(s)])"
All of "variants not matching own regex", "twin hits", "baseline hits" and "missing twins" must be empty. Iterate until they are.

Final report (short): the self-check output, claimed subs with variant counts, SKIPPED with reasons, any cross-matches. Do not modify any other file.

## Final report (verbatim)

I wrote `C:\Users\okori\umbra\tools_local\depth4_collection.py`. The self-check came back clean on the first run, and no other file was changed.

**Self-check output:**
```
variants not matching own regex []
twin hits []
baseline hits []
cross []
subs 20 variants 46 twins 39 missing twins []
```

**Claimed subs (variant count):**
- **T1557.001** (3): Responder.py `-I`, Invoke-Inveigh, ntlmrelayx `-t`/`-tf`
- **T1557.002** (3): arpspoof `-t`, ettercap `-M arp`, bettercap `arp.spoof on`
- **T1557.003** (3): mitm6 `-d`, bettercap `dhcp6.spoof on`, yersinia `dhcp -attack`
- **T1557.004** (3): airbase-ng `-e`, hostapd-mana, wifiphisher `-e`
- **T1560.001** (3): rar `a -hp`, 7z `a -p`, zip `-P`
- **T1560.002** (2): python `-c` with shutil/zipfile/tarfile, PowerShell `[IO.Compression.ZipFile]::CreateFromDirectory`
- **T1602.001** (3): snmpwalk of the full tree, snmpbulkwalk from the root, snmp-check
- **T1602.002** (2): snmpset of the Cisco CONFIG-COPY-MIB OIDs, the msfconsole `cisco_config_tftp` module
- **T1213.001** (2): curl to the Confluence REST API with `limit` of 100 or more, conf-thief.py
- **T1213.002** (2): SnaffPoint, a SharePoint `_api/search/query` call searching for password/secret/credential
- **T1213.003** (2): ghorg clone, `gh repo list --limit` of 1000 or more
- **T1213.005** (2): slackdump, TeamFiltration `--exfil`
- **T1213.006** (2): mysqldump `--all-databases` to a temp path, pg_dumpall to /tmp, /dev/shm or /var/tmp
- **T1074.001** (2): robocopy/xcopy of several document types into ProgramData, Public or Temp; `find -exec cp` into a temp directory
- **T1074.002** (2): robocopy/xcopy to an ADMIN$ or C$ share path, scp from a hidden temp directory to a remote temp directory
- **T1114.001** (2): copying Outlook .ost/.pst files, PowerShell using the Outlook COM object with `GetDefaultFolder`
- **T1114.002** (2): MailSniper `Invoke-Global/SelfMailSearch`, `New-MailboxExportRequest`
- **T1114.003** (2): `New-InboxRule -ForwardTo/-ForwardAsAttachmentTo/-RedirectTo`, `Set-Mailbox -ForwardingSmtpAddress` with an address
- **T1056.001** (2): PowerSploit Get-Keystrokes, `logkeys --start`
- **T1056.002** (2): `PromptForCredential` followed by `GetNetworkCredential().Password`, osascript `display dialog` with hidden answer

Variants tagged SYNTHETIC because they use invented paths or arguments: `zip_password_linux`, `python_shutil_make_archive`, `confluence_api_bulk_export`, `sharepoint_search_secrets`, `gh_repo_list_mass`, both T1074.001 variants, both T1074.002 variants, and `copy_outlook_ost`. All others are tagged "".

Twins cover the closest normal actions, including:
- a plain 7z/zip with no password
- a scoped mysqldump, and an `--all-databases` dump into /var/backups
- `Get-InboxRule`, `New-InboxRule -MoveToFolder`, and `Set-Mailbox -ForwardingSmtpAddress $null`
- a scoped snmpwalk of `IF-MIB::ifDescr`
- `robocopy /MIR` as a user backup, and a copy to a department `Reports$` share
- `Get-Credential | Export-Clixml`

**SKIPPED:**
- **T1560.003**: custom archiving or encoding happens inside the malware's own code, so there is no specific command-line form.
- **T1213.004**: CRM collection is web or API traffic, with no distinctive process command line.
- **T1056.003**: web portal capture is a change to server-side web content, not a process command line.
- **T1056.004**: credential API hooking happens inside the process, so the command line is not specific.

**Cross-matches:** none.
