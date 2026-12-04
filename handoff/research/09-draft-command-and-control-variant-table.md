# Subagent: Draft Command and Control variant table

Source: agent-abadda424bf504bfb.jsonl

## Task given to the subagent (verbatim)

You are drafting detection CONTENT (a Python data file) for a deterministic security anomaly-detection library. Defensive work: command-line patterns a SOC uses to detect attacker activity, based only on public detection content (SigmaHQ process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure examples, public DFIR reports). No employer or confidential content.

Tactic: Command and Control (TA0011).
STEP 1: Fetch https://attack.mitre.org/tactics/TA0011/ (WebFetch) and list every sub-technique ID on the page. Use ONLY those IDs. EXCLUDE these, already covered elsewhere: T1071.004, T1090.003, T1102.002, T1568.002. Also exclude any ID listed in C:\Users\okori\umbra\dev2\code\umbra_core\attack_ids.json under "revoked" or "deprecated" (check with Python).

Write C:\Users\okori\umbra\tools_local\depth5_c2.py containing exactly three module-level pure-literal dicts:
VARIANTS = {"T1105": ...}   NO: only SUB-techniques (IDs with a dot) may be keys.
VARIANTS = {"T1090.001": [(variant_id, cmdline, regex, tag), ...], ...}
TWINS = {"T1090.001": [(twin_id, cmdline, note), ...], ...}
SKIPPED = {"T1001.002": "reason", ...}   # every remaining C2 sub you do not claim, with a one-line reason

Rules:
1. A detector sees ONE process command line per entity-day; the first whitespace token is the executable; process name = cmdline.split()[0]. Write commands as attackers run them. Good candidates: internal/external proxies and port forwarding (netsh interface portproxy add v4tov4, ssh -R/-L/-D reverse or dynamic tunnels to external hosts, chisel client/server, ligolo, plink -R, socat TCP-LISTEN...TCP: relays), multi-hop proxies other than Tor (proxychains), domain fronting (curl -H "Host:" mismatched with --resolve or a CDN front), protocol tunneling sub-techniques if listed, DNS tunneling tools (iodine, dnscat2) if a matching sub exists, web service C2 (one-way / bidirectional via public paste/API services written with example domains), non-standard encoding (certutil -encode/-decode is a common twin issue), data obfuscation (steganography tools like steghide embed), web protocols (curl/wget/Invoke-WebRequest with C2-like patterns), file transfer protocols (ftp -s:script, tftp -i GET), mail protocols (swaks/sendemail with attachments to external), dynamic resolution DGA / fast flux tooling if a sub fits, encrypted channel (openssl s_client reverse shell: mkfifo ... | openssl s_client -connect), remote access software sub-techniques if listed (AnyDesk --install silently, ngrok tcp, cloudflared tunnel --url, ScreenConnect silent install; note: legit admin installs are TWINS), traffic signaling (knockd/port-knocking clients). Only claim a sub whose ID is on the page and not excluded.
2. Each claimed sub: 2 or 3 VARIANTS (distinct real tool forms) and at least 1 TWIN (closest LEGITIMATE action that must NOT fire, e.g. ssh -L 5432:localhost:5432 to an internal bastion vs ssh -R to an external IP; netsh interface portproxy show all; an admin's certutil -hashfile; ftp to an internal mirror without a script).
3. regex: used with re.search(regex, cmdline, re.IGNORECASE). Anchor on the executable when possible. CRITICAL lesson from the previous batch: never use the construction r"tool\s.*\s-flag" (it consumes the only space and misses the very common form where the flag comes first). Use r"^tool(\.exe)?\b(?=.*\s-flag\b)" lookaheads so option ORDER does not matter. Allow global options before a subcommand where the tool permits it.
4. Each variant's regex must match its own cmdline. NO twin of ANY sub may match ANY regex in the file. No variant of sub X should match regexes of sub Y (report any).
5. Must not fire on the synthetic benign baseline "<process> --user u123" for processes like notepad.exe, chrome.exe, powershell.exe, cmd.exe, bash, ssh, python.exe, curl, wget, netsh.exe, certutil.exe, ftp.exe.
6. Network literals: RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x only. Domains: *.example, *.example.net. No real company or service names EXCEPT well-known public tool/binary names (ngrok, cloudflared, AnyDesk, chisel, socat are fine as binary names).
7. tag: "" for real public tool/LOLBin syntax; "SYNTHETIC" when you invented paths/arguments beyond public syntax.
8. Skip (SKIPPED with reason) anything not visible in a single process command line with a specific low-FP pattern (e.g. junk-data protocol impersonation inside a custom implant, encrypted channel inside malware code).

Self-check before finishing (Windows; Python at C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python):
(a) run: C:/Users/okori/umbra/umbra-handoff/code/.venv/Scripts/python -I -c "import re,runpy; d=runpy.run_path(r'C:\Users\okori\umbra\tools_local\depth5_c2.py'); V,T=d['VARIANTS'],d['TWINS']; rx=[(s,re.compile(r,re.I)) for s,vs in V.items() for _,_,r,_ in vs]; bad=[(s,v) for s,vs in V.items() for v,c,r,_ in vs if not re.search(r,c,re.I)]; tw=[(s,t,s2) for s,ts in T.items() for t,c,_ in ts for s2,r in rx if r.search(c)]; base=[(s2,p) for p in ['powershell.exe','cmd.exe','bash','ssh','python.exe','curl','wget','netsh.exe','certutil.exe','ftp.exe','socat','ngrok'] for s2,r in rx if r.search(p+' --user u001')]; cross=sorted({(s,s2) for s,vs in V.items() for v,c,_,_ in vs for s2,r in rx if s2!=s and r.search(c)}); print('own',bad); print('twin',tw); print('base',base); print('cross',cross); print('subs',len(V),'variants',sum(map(len,V.values())),'twins',sum(map(len,T.values())),'missing twins',[s for s in V if not T.get(s)]); import json; j=json.load(open(r'C:\Users\okori\umbra\dev2\code\umbra_core\attack_ids.json')); dead=set(j['revoked'])|set(j['deprecated']); print('dead ids used', [s for s in list(V)+list(d['SKIPPED']) if s in dead]); print('non-sub keys', [s for s in V if '.' not in s]); print('control chars', [s for s,vs in V.items() for _,_,r,_ in vs if any(ord(ch)<32 for ch in r)])"
All of own/twin/base/missing twins/dead ids/non-sub keys/control chars must be empty.
(b) Behavioural flag-order check: for every variant, try moving each option token (starting with - or /) to just after the executable (and, for subcommand tools, just after the subcommand); for each reordered form that is a VALID command for that tool, the regex must still match. Fix regexes until valid reorders match. Report any valid reorder you deliberately do not support.
Write the file with plain LF line endings. Do not modify any other file.

Final report (short): the self-check output, claimed subs with variant counts, SKIPPED with reasons, the ATT&CK page version you saw, and any deliberate gaps.

## Final report (verbatim)

I wrote `C:\Users\okori\umbra\tools_local\depth5_c2.py`. It claims 14 Command and Control sub-techniques with 32 variants and 38 twins, skips the other 9, and every self-check list came back empty. The file is plain ASCII with LF line endings, and no other file was changed.

**ATT&CK page version:** content v20.1 (website v5.2.1); TA0011 last modified 25 April 2025. The page lists 27 sub-techniques. Removing your 4 exclusions (T1071.004, T1090.003, T1102.002, T1568.002) leaves 23. None of them is listed as revoked or deprecated in `attack_ids.json`.

**Self-check (a) output:**
```
own []
twin []
base []
cross []
subs 14 variants 32 twins 38 missing twins []
dead ids used []
non-sub keys []
control chars []
```
Variants of different sub-techniques never match each other's regexes.

**Self-check (b), option order:** I scripted 116 reordered forms (each option alone, and each option with its value, moved to just after the executable, and also after the subcommand for netsh, chisel, steghide, code and devtunnel). 4 did not match, and all 4 are commands the tool would not accept:
- `ssh -R -fN 8080:...` and `plink -R -ssh ...` split `-R` from its value.
- `curl -H -s "Host: ..."` splits `-H` from its value.
- `cmd.exe --set-password /c ...` moves an AnyDesk option onto cmd.

I also hand-tested 20 extra valid forms and all matched. Examples: `ssh -NfR`, `ssh -R8080:...`, `-o ...` before `-R`, `curl --header 'Host:'`, `-H'Host:'` after the URL, `netsh -r host ...`, `msiexec /qn /i <url>`, socat addresses swapped, `knock host p:tcp p:udp p -v`, `steghide --embed`, `outguess -r`.

**Claimed sub-techniques (variant count):**
- T1090.001 Internal Proxy (2): netsh portproxy add/set v4tov4; socat TCP-LISTEN relay to TCP:
- T1090.002 External Proxy (3): ssh -R; plink -R; chisel client R:socks. The R is matched case-sensitively, so `plink -raw` does not fire.
- T1090.004 Domain Fronting (2): curl -H and wget --header with a Host: header. The URL must be an https hostname that differs from the Host value.
- T1071.001 Web Protocols (2): a PowerShell download-and-IEX loop with sleep; a bash `while` loop running `curl | bash` with sleep (SYNTHETIC).
- T1071.002 File Transfer Protocols (2): `ftp -s:script`; `tftp -i ... GET`.
- T1071.003 Mail Protocols (2): swaks --attach; sendemail -a.
- T1071.005 Publish/Subscribe Protocols (2, both SYNTHETIC): mosquitto_sub piped to sh; recon command output piped to mosquitto_pub.
- T1132.001 Standard Encoding (2, both SYNTHETIC): `$(... | base64)` fed into curl/wget/dig; PowerShell ToBase64String plus a web call.
- T1001.002 Steganography (3): steghide embed; steghide extract; outguess -d/-r.
- T1573.001 Symmetric Cryptography (2): cryptcat -e/-l; `openssl enc` piped to nc (SYNTHETIC).
- T1573.002 Asymmetric Cryptography (3): mkfifo with openssl s_client reverse shell; `ncat --ssl -e`; socat OPENSSL: with EXEC:
- T1219.001 IDE Tunneling (2): `code tunnel --accept-server-license-terms`; `devtunnel host --allow-anonymous/-a`.
- T1219.002 Remote Desktop Software (3): AnyDesk --set-password piped via cmd/PowerShell; AnyDesk --install into a user-writable path with --silent; msiexec ScreenConnect .msi from a raw-IP URL with /q.
- T1205.001 Port Knocking (2): knock client with 2 or more ports; bash for-loop running `nmap --max-retries 0`.

**SKIPPED (9):**
- T1132.002 Non-Standard Encoding: implemented inside the implant.
- T1001.001 Junk Data: implant protocol padding.
- T1001.003 Protocol or Service Impersonation: implant code.
- T1568.001 Fast Flux DNS: visible only in DNS telemetry.
- T1568.003 DNS Calculation: done inside malware.
- T1219.003 Remote Access Hardware: IP-KVM sits outside the host's process tree.
- T1205.002 Socket Filters: attached through setsockopt/BPF in code.
- T1102.001 Dead Drop Resolver and T1102.003 One-Way Communication: an ordinary HTTPS GET; a low false-positive pattern would need real service names, which the rules forbid.

**Deliberate gaps and false-positive risks:**
- netsh abbreviations such as `netsh i p a v ...` are not matched.
- Legitimate WSL-style `portproxy add` by developers will fire.
- Scripted admin `ftp -s:` jobs and admin `AnyDesk --set-password` deployments will fire.
- ngrok and cloudflared are not covered. They belong to T1572 Protocol Tunneling, which has no sub-techniques and so can't be a key. External-proxy use of them is uncovered.
- Shell one-liners are only checked at the outer level; option order inside the `-c` script is not tested.
- The ssh/plink -R detection does not check whether the destination is external, so a reverse forward to an internal host also fires.
- The ScreenConnect variant only fires when the .msi is fetched from a raw-IP URL.

The reorder script is at `C:\Users\okori\AppData\Local\Temp\claude\5d7782cac4f79f03\ce7550cb-7bf6-4824-91c2-d68eecc198e7\scratchpad\reorder.py`.
