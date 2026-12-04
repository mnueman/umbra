# Subagent: Draft Lateral Movement variant table

Source: agent-a37b28a1e86d5810f.jsonl

## Task given to the subagent (verbatim)

You are drafting detection CONTENT (a Python data file) for a deterministic security anomaly-detection library. Defensive work: these are command-line patterns a SOC uses to detect attacker activity, based only on public detection content (SigmaHQ process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure examples, public DFIR reports). No employer or confidential content.

Tactic: Lateral Movement (TA0008). Allowed sub-techniques (MITRE ATT&CK, current): T1563.001 SSH Hijacking, T1563.002 RDP Hijacking, T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1021.003 Distributed Component Object Model, T1021.004 SSH, T1021.005 VNC, T1021.006 Windows Remote Management, T1021.007 Cloud Services, T1021.008 Direct Cloud VM Connections, T1550.001 Application Access Token, T1550.002 Pass the Hash, T1550.003 Pass the Ticket, T1550.004 Web Session Cookie. Use ONLY these IDs.

Write the file C:\Users\okori\umbra\tools_local\depth4_lateral.py containing exactly three module-level dicts (pure literals):

VARIANTS = {"T1021.002": [(variant_id, cmdline, regex, tag), ...], ...}
TWINS = {"T1021.002": [(twin_id, cmdline, note), ...], ...}
SKIPPED = {"T1550.004": "reason", ...}

Rules:
1. A detector sees ONE process command line string per entity-day. The first whitespace token is the executable (e.g. "psexec.exe", "wmic.exe", "powershell.exe", "ssh", "tscon.exe", "aws"); the record's process name is cmdline.split()[0]. Write commands as an attacker would run them.
2. Each claimed sub gets 2 or 3 VARIANTS (distinct real exploit/tool forms) and at least 1 TWIN (the closest LEGITIMATE admin action that must NOT fire: e.g. an admin's plain "mstsc.exe" with no target vs an attacker's scripted RDP with cmdkey-stored creds; a normal "ssh admin@host" vs hijacking another user's agent socket; "net use" mapping a normal departmental share vs mounting ADMIN$/C$).
3. regex: applied with re.search(regex, cmdline, re.IGNORECASE). Anchor on the executable where possible. Each variant's regex must match its own cmdline. NO twin of ANY sub may match ANY regex in the file. Prefer that a variant of sub X does not match regexes of sub Y (report cross-matches).
4. A rule must not fire on the benign synthetic baseline, whose command lines are exactly "<process> --user u123" for processes like notepad.exe, chrome.exe, outlook.exe, powershell.exe, cmd.exe, svchost.exe, explorer.exe, ssh, bash, mstsc.exe, python.exe.
5. Only network literals from RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x.x.x; hostnames like srv01.corp.example. Fake hashes/tickets like aad3b435b51404eeaad3b435b51404ee are fine. No real company names (tool names like Impacket, Rubeus, mimikatz, CrackMapExec, evil-winrm are fine).
6. tag: "" for real public tool/LOLBin syntax; "SYNTHETIC" when you invented paths/arguments beyond public syntax.
7. Skip a sub (SKIPPED with a one-line reason) if it cannot be seen in a single process command line with a specific, low-false-positive pattern (e.g. web session cookie reuse happens in a browser, not a command line). Do not force weak rules.

Before finishing, self-check with this command (Windows machine, Git Bash available):
C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python -I -c "import re,runpy; d=runpy.run_path(r'C:\Users\okori\umbra\tools_local\depth4_lateral.py'); V,T=d['VARIANTS'],d['TWINS']; rx=[(s,re.compile(r,re.I)) for s,vs in V.items() for _,_,r,_ in vs]; bad=[(s,v) for s,vs in V.items() for v,c,r,_ in vs if not re.search(r,c,re.I)]; tw=[(s,t,s2) for s,ts in T.items() for t,c,_ in ts for s2,r in rx if r.search(c)]; base=[(s2,p) for p in ['powershell.exe','cmd.exe','bash','ssh','mstsc.exe','python.exe','aws','az','wmic.exe','net.exe','psexec.exe','winrs.exe'] for s2,r in rx if r.search(p+' --user u001')]; cross=sorted({(s,s2) for s,vs in V.items() for v,c,_,_ in vs for s2,r in rx if s2!=s and r.search(c)}); print('variants not matching own regex',bad); print('twin hits',tw); print('baseline hits',base); print('cross',cross); print('subs',len(V),'variants',sum(map(len,V.values())),'twins',sum(map(len,T.values())),'missing twins',[s for s in V if not T.get(s)])"
All of "variants not matching own regex", "twin hits", "baseline hits" and "missing twins" must be empty. Iterate until they are.

Final report (short): the self-check output, claimed subs with variant counts, SKIPPED with reasons, any cross-matches. Do not modify any other file.

## Final report (verbatim)

I wrote C:\Users\okori\umbra\tools_local\depth4_lateral.py, and the self-check passed on the first run with all four required lists empty and no cross-matches. I did not change any other file.

Self-check output:
```
variants not matching own regex []
twin hits []
baseline hits []
cross []
subs 12 variants 32 twins 27 missing twins []
```

**Claimed sub-techniques (variant count):**
- T1563.001 SSH Hijacking (2): ssh with `-o IdentityAgent=/tmp/ssh-*/agent.N`; `env SSH_AUTH_SOCK=/tmp/ssh-*/agent.N ssh ...`
- T1563.002 RDP Hijacking (3): `tscon N /dest:rdp-tcp#`; `sc create ... binpath= "...tscon N /dest:..."`; mimikatz `ts::remote /id:N`
- T1021.001 RDP (3): cmdkey `/generic:TERMSRV/... /pass:`; reg add setting fDenyTSConnections to 0; SharpRDP `computername= command=`
- T1021.002 SMB/Admin Shares (3): net use to `\\host\ADMIN$` or `C$`; psexec `\\host` with `-u`/`-p`; impacket-smbexec/psexec with the password inline
- T1021.003 DCOM (3): PowerShell GetTypeFromProgID('MMC20.Application', host); GetTypeFromCLSID with the ShellWindows/ShellBrowserWindow CLSIDs; impacket-dcomexec
- T1021.004 SSH (3): `sshpass -p ... ssh`; plink with `-pw`; ssh with `StrictHostKeyChecking=no` plus `UserKnownHostsFile=/dev/null`
- T1021.005 VNC (2): UltraVNC `winvnc -connect` (reverse connection); TightVNC `tvnserver -controlservice -connect`
- T1021.006 WinRM (3): winrs with `-r:` and `-p:`; evil-winrm `-i`; `cscript winrm.vbs invoke Create wmicimv2/Win32_Process`
- T1021.008 Direct Cloud VM Connections (2): `aws ec2-instance-connect send-serial-console-ssh-public-key`; `az serial-console connect`
- T1550.001 Application Access Token (2): Connect-AzAccount/MgGraph/AzureAD with `-AccessToken`; TokenTactics `Invoke-RefreshTo*Token -refreshToken`
- T1550.002 Pass the Hash (3): mimikatz `sekurlsa::pth /ntlm:`; impacket `-hashes LM:NT`; crackmapexec/nxc `-H <hash>`
- T1550.003 Pass the Ticket (3): `Rubeus ptt /ticket:`; mimikatz `kerberos::ptt`; impacket `-k -no-pass`

Every tag is "" because all commands use public tool syntax. Hostnames, IPs, hashes and tickets are placeholders: RFC 5737 or 10.x addresses and fake values.

**SKIPPED:**
- T1021.007 Cloud Services: signing in to a cloud service with valid credentials (az login, Connect-*, aws configure) looks the same on the command line as normal admin use, so there is no low-false-positive pattern.
- T1550.004 Web Session Cookie: reusing a stolen session cookie happens inside a browser or HTTP client, not in a distinctive process command line.

**Rules most likely to cause false positives (judgement calls, not test failures):**
- The T1021.005 VNC rules can fire on genuine helpdesk use of reverse-connect VNC.
- The T1550.001 `Connect-AzAccount -AccessToken` rule can fire on automation that legitimately passes a token.
