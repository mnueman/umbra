# Subagent: Draft Impact variant table

Source: agent-a4de89b40a5c40ce4.jsonl

## Task given to the subagent (verbatim)

You are drafting detection CONTENT (a Python data file) for a deterministic security anomaly-detection library. Defensive work: these are command-line patterns a SOC uses to detect attacker activity, based only on public detection content (SigmaHQ process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure examples, public DFIR / ransomware reports). No employer or confidential content.

Tactic: Impact (TA0040). Allowed sub-techniques (MITRE ATT&CK, current): T1485.001 Lifecycle-Triggered Deletion, T1565.001 Stored Data Manipulation, T1565.002 Transmitted Data Manipulation, T1565.003 Runtime Data Manipulation, T1491.001 Internal Defacement, T1491.002 External Defacement, T1561.001 Disk Content Wipe, T1561.002 Disk Structure Wipe, T1499.001 OS Exhaustion Flood, T1499.002 Service Exhaustion Flood, T1499.003 Application Exhaustion Flood, T1499.004 Application or System Exploitation, T1498.001 Direct Network Flood, T1498.002 Reflection Amplification, T1496.001 Compute Hijacking, T1496.002 Bandwidth Hijacking, T1496.003 SMS Pumping, T1496.004 Cloud Service Hijacking. Use ONLY these IDs.

Write the file C:\Users\okori\umbra\tools_local\depth4_impact.py containing exactly three module-level dicts (pure literals):

VARIANTS = {"T1561.001": [(variant_id, cmdline, regex, tag), ...], ...}
TWINS = {"T1561.001": [(twin_id, cmdline, note), ...], ...}
SKIPPED = {"T1565.003": "reason", ...}

Rules:
1. A detector sees ONE process command line string per entity-day. The first whitespace token is the executable (e.g. "dd", "sdelete64.exe", "cipher.exe", "aws", "xmrig", "hping3", "reg.exe"); the record's process name is cmdline.split()[0]. Write commands as an attacker would run them.
2. Each claimed sub gets 2 or 3 VARIANTS (distinct real tool forms) and at least 1 TWIN (closest LEGITIMATE action that must NOT fire: e.g. dd writing an ISO to a USB stick vs dd of /dev/zero over the system disk; an admin setting a 365-day S3 lifecycle rule vs a 1-day Expiration on all objects; a GPO wallpaper change by IT vs a ransom note wallpaper from %TEMP%).
3. regex: applied with re.search(regex, cmdline, re.IGNORECASE). Anchor on the executable where possible. Each variant's regex must match its own cmdline. NO twin of ANY sub may match ANY regex in the file. Prefer that a variant of sub X does not match regexes of sub Y (report cross-matches).
4. A rule must not fire on the benign synthetic baseline, whose command lines are exactly "<process> --user u123" for processes like notepad.exe, chrome.exe, powershell.exe, cmd.exe, bash, dd, aws, python.exe.
5. Only network literals from RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x.x.x; domains like corp.example, pool.example.net. No real company names (tool names like xmrig, hping3, sdelete, LOIC are fine).
6. tag: "" for real public tool/LOLBin syntax; "SYNTHETIC" when you invented paths/arguments beyond public syntax.
7. Skip a sub (SKIPPED with a one-line reason) if it cannot be seen in a single process command line with a specific, low-false-positive pattern (e.g. runtime data manipulation, SMS pumping, application exploitation). Do not force weak rules.

Before finishing, self-check with this command (Windows machine, Git Bash available):
C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python -I -c "import re,runpy; d=runpy.run_path(r'C:\Users\okori\umbra\tools_local\depth4_impact.py'); V,T=d['VARIANTS'],d['TWINS']; rx=[(s,re.compile(r,re.I)) for s,vs in V.items() for _,_,r,_ in vs]; bad=[(s,v) for s,vs in V.items() for v,c,r,_ in vs if not re.search(r,c,re.I)]; tw=[(s,t,s2) for s,ts in T.items() for t,c,_ in ts for s2,r in rx if r.search(c)]; base=[(s2,p) for p in ['powershell.exe','cmd.exe','bash','dd','aws','python.exe','reg.exe','cipher.exe','sdelete.exe','diskpart.exe','curl','az'] for s2,r in rx if r.search(p+' --user u001')]; cross=sorted({(s,s2) for s,vs in V.items() for v,c,_,_ in vs for s2,r in rx if s2!=s and r.search(c)}); print('variants not matching own regex',bad); print('twin hits',tw); print('baseline hits',base); print('cross',cross); print('subs',len(V),'variants',sum(map(len,V.values())),'twins',sum(map(len,T.values())),'missing twins',[s for s in V if not T.get(s)])"
All of "variants not matching own regex", "twin hits", "baseline hits" and "missing twins" must be empty. Iterate until they are.

Final report (short): the self-check output, claimed subs with variant counts, SKIPPED with reasons, any cross-matches. Do not modify any other file.

## Final report (verbatim)

I wrote C:\Users\okori\umbra\tools_local\depth4_impact.py and the self-check passes with no failures. The first run found three regexes that didn't match their own command lines (wipefs, slowhttptest, ping): `^tool\s+` followed by a lookahead needing `\s-flag` used up the only space. I changed those anchors to `^tool\b` and reran. No other file was touched.

Self-check output (final run):
```
variants not matching own regex []
twin hits []
baseline hits []
cross []
subs 11 variants 30 twins 20 missing twins []
```

**Claimed subs (11 subs, 30 variants, 20 twins)**
| Sub | Variants | What they cover | Twins |
|---|---|---|---|
| T1485.001 | 3 | `aws s3api put-bucket-lifecycle-configuration` with Expiration Days 0/1; the same with NoncurrentVersionExpiration NoncurrentDays 0/1; `az storage account management-policy create` with delete at 0/1 days | 2 |
| T1491.001 | 3 | `reg.exe` setting Wallpaper to an image in Temp/Public/ProgramData; `reg.exe` LegalNoticeText containing ransom words; PowerShell `SystemParametersInfo(20, ...)` with a `$env:TEMP` image (SYNTHETIC) | 2 |
| T1491.002 | 2 | `bash` writing "hacked by" into a webroot index; `cmd.exe` copying a staged page from Public/Temp into `inetpub\wwwroot` (both SYNTHETIC) | 2 |
| T1561.001 | 3 | `dd` from /dev/zero or urandom to a whole disk (excludes `count=1`); `shred` on a block device; `cat /dev/urandom > /dev/sda` | 2 |
| T1561.002 | 3 | `dd` with `count=1` over the MBR; `wipefs -a`; `sgdisk --zap-all` / `-Z` | 3 |
| T1499.001 | 3 | `hping3` SYN flood; `hping3` SYN with `--rand-source`; bash fork bomb | 1 |
| T1499.002 | 3 | `slowloris`; `slowhttptest` with `-H/-B/-R/-X` and many connections; `goldeneye.py` | 1 |
| T1498.001 | 3 | `hping3` UDP/ICMP flood without spoofing; `hping3` ICMP flood with large payload; `ping -f -s` with a large packet size | 2 |
| T1498.002 | 2 | `hping3` spoofed `-a` UDP to reflector ports (19/53/123/161/389/1900/11211); `nping -S` spoofed UDP to the same ports (SYNTHETIC) | 1 |
| T1496.001 | 3 | `xmrig -o` to a pool; `minerd`/`cpuminer` with `stratum+tcp`; `t-rex.exe` with stratum | 2 |
| T1496.004 | 2 | `aws bedrock delete-model-invocation-logging-configuration`; `aws ec2 run-instances` with a p/g GPU type and `--count` of 10 or more (SYNTHETIC) | 2 |

**SKIPPED**
- **T1565.001:** stored-data edits are made with normal tools, so there is no specific command-line pattern.
- **T1565.002:** the tampering happens to traffic in flight, not in a distinctive command line.
- **T1565.003:** the tampering happens inside process memory or display logic, with no command-line signal.
- **T1499.003:** expensive app requests look the same as normal client traffic.
- **T1499.004:** the DoS is a payload-specific network exploit, not a process command line.
- **T1496.002:** proxyware can only be recognised by commercial product names, and generic proxy commands give too many false positives.
- **T1496.003:** SMS pumping is API traffic, with no host command line.

**Cross-matches:** none. To keep the related subs apart I made three regexes exclude each other's command lines:
- The T1561.001 `dd` regex skips `count=1`, which is the MBR wipe in T1561.002.
- The T1498.001 `hping3` regex skips spoofed commands (`-a` / `--spoof`), which belong to T1498.002.
- SYN floods count as T1499.001, and UDP/ICMP floods count as T1498.001.

**Where the rules are weakest:**
- The T1496.004 GPU-fleet rule is the closest to normal admin activity.
- `bedrock delete-model-invocation-logging-configuration` overlaps with defense-evasion techniques, which are outside this tactic.
