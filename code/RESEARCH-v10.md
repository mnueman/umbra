# Research, Umbra Day 4 3 PM continuation (2026-12-02)

25 sources read this run. What each changed or informed.

- S1. Elastic: "Potential Credential Access via LSASS Memory Dump". https://www.elastic.co/guide/en/security/current/potential-credential-access-via-lsass-memory-dump.html
  Use: LSASS dump rule shape; tool names in the cmdline, not the access alone (rule_lsass_tool).
- S2. Elastic: "Potential Credential Access via Renamed COM+ Services DLL". https://www.elastic.co/guide/en/security/current/potential-credential-access-via-renamed-com-services-dll.html
  Use: Renamed comsvcs.dll still dumps via the MiniDump export; pattern keys on the export, not the path.
- S3. SigmaHQ: "Process Memory Dump Via Comsvcs.DLL" (id 646ea171-dded-4578-8a4d-65e9822892e3, level high). https://detection.fyi/sigmahq/sigma/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs
  Use: comsvcs MiniDump, MiniDumpW and #24 ordinal forms; ordinal wrap #65560 added after reading it.
- S4. SigmaHQ: "HackTool - Mimikatz Execution" (id a642964e-bead-4bed-8910-1bb4d63e3b4d, level high). https://detection.fyi/sigmahq/sigma/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line/
  Use: mimikatz sekurlsa module names in the anchor pattern set.
- S5. MITRE CAR-2019-07-002: "Lsass Process Dump via Procdump". https://car.mitre.org/analytics/CAR-2019-07-002/
  Use: procdump -ma lsass is a known admin false-positive source; why procdump is excluded from the anchor and reported as an evasion.
- S6. Splunk ESCU: "Windows Rundll32 Comsvcs Memory Dump". https://research.splunk.com/endpoint/76bb9e35-f314-4c3d-a385-83c72a13ce4e/
  Use: Second vendor confirmation of the comsvcs memory-dump pattern.
- S7. MITRE ATT&CK "Updates - April 2026" (v19). https://attack.mitre.org/resources/updates/updates-april-2026/
  Use: ATT&CK v19 April 2026 update: T1562 revoked and split into T1685/T1686 under TA0112 Defense Impairment.
- S8. MITRE T1685 page. https://attack.mitre.org/techniques/T1685
  Use: T1685 sub-technique list, checked against the impair pack (T1685.007 exists in the live page, outside the pinned v19.2 map).
- S9. Elastic: "Remap detection rules to MITRE ATT&CK v19". https://www.elastic.co/docs/solutions/security/detect-and-alert/remap-mitre-attack
  Use: Vendor remap doc: confirms the T1562.x to T1685/T1686 mapping used by REVOKED_BY.
- S10. Atomic Red Team T1562.001, pinned commit: https://github.com/redcanaryco/atomic-red-team/blob/9e5b12c4912c07562aec7500447b11fa3e17e254/atomics/T1562.001/T1562.001.md. https://github.com/redcanaryco/atomic-red-team/blob/9e5b12c4912c07562aec7500447b11fa3e17e254/atomics/T1562.001/T1562.001.md
  Use: Atomic Red Team T1562.001 commands, pinned commit; variant command forms.
- S11. Elastic: "Disabling Windows Defender Security Settings via PowerShell". https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_disabling_windows_defender_powershell
  Use: Defender settings tampering via PowerShell (context for T1685.003).
- S12. Elastic: "Disable Windows Event and Security Logs Using Built-in Tools". https://www.elastic.co/guide/en/security/8.17/disable-windows-event-and-security-logs-using-built-in-tools.html
  Use: wevtutil / auditpol / logman / Set-Service EventLog forms; Set-Service EventLog Disabled variant added (T1685.001 now 5 variants).
- S13. Elastic: "Tampering of Shell Command-Line History". https://www.elastic.co/guide/en/security/current/tampering-of-shell-command-line-history.html
  Use: Shell history tampering (context for T1685.006).
- S14. SigmaHQ: "Firewall Disabled via Netsh.EXE" (level medium). https://detection.fyi/sigmahq/sigma/windows/process_creation/proc_creation_win_netsh_fw_disable/
  Use: netsh firewall disable (T1686.003), noted as out of the pinned map, not shipped.
- S15. Elastic: "AWS CloudTrail Log Suspended". https://www.elastic.co/guide/en/security/8.18/aws-cloudtrail-log-suspended.html
  Use: CloudTrail StopLogging / DeleteTrail (T1685.002 variants; boto3 form added in hardening).
- S16. Splunk: "Change To Safe Mode With Network Config". https://research.splunk.com/endpoint/81f1dce0-0f18-11ec-a5d7-acde48001122/
  Use: bcdedit safeboot network config, considered, not shipped.
- S17. WA Cyber Security Unit ADS: "Potential PowerShell Downgrade Attack". https://soc.cyber.wa.gov.au/guidelines/TTP_Hunt/ADS_forms/T1562.001-Impair-Defenses-Disable-or-Modify-Tools-Potential-PowerShell-Downgrade-Attack/
  Use: PowerShell downgrade ADS, considered, not shipped.
- S18. SigmaHQ: "Audit Rules Deleted Via Auditctl" (level high). https://detection.fyi/sigmahq/sigma/linux/process_creation/proc_creation_lnx_auditctl_clear_rules/
  Use: auditctl -D rule deletion (T1685.004 variant).
- S19. Elastic: "Attempt to Disable Auditd Service". https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/defense_evasion_attempt_to_disable_auditd_service
  Use: Attempt to disable auditd: systemctl/service/chkconfig/update-rc.d forms added.
- S20. Rubinstein et al., "ANTIDOTE: Understanding and Defending against Poisoning of Anomaly Detectors", IMC 2009. https://ptolemy.berkeley.edu/projects/truststc/pubs/725/IMC.2009.pdf
  Use: Boiling-frog poisoning: about 15% per-week growth evades a naive detector over 70% of the time in 3 weeks; robust estimation keeps it under 20%. Basis for R5 ramp-suspect closure.
- S21. Kravchik and Shabtai, "Can't Boil This Frog" (arXiv 2002.02741). https://ar5iv.labs.arxiv.org/html/2002.02741
  Use: Can't Boil This Frog: slow poisoning against learned detectors; supports quarantining whole ramp windows rather than single days.
- S22. Tartakovsky, Polunchenko and Sokolov, "Efficient Computer Network Anomaly Detection by Changepoint Detection Methods" (arXiv 1212.1829). https://ar5iv.arxiv.org/html/1212.1829
  Use: CUSUM / Shiryaev-Roberts changepoint detection for slow drifts; candidate for a ramp-onset detector (next).
- S23. OCSF docs: "Understanding OCSF". https://raw.githubusercontent.com/ocsf/ocsf-docs/main/overview/understanding-ocsf.md
  Use: OCSF event classes and attributes: basis for source_map.FIELD_MAP.
- S24. Tenzir OCSF 1.7.0 class reference. https://docs.tenzir.com/reference/ocsf/1-7-0/classes
  Use: OCSF 1.7.0 class ids (1001, 1006, 1007, 1008, 3002, 4001, 4002, 4003, 6003).
- S25. AWS: "OCSF in Security Lake". https://docs.aws.amazon.com/security-lake/latest/userguide/open-cybersecurity-schema-framework.html
  Use: AWS Security Lake source to OCSF class mapping (CloudTrail to API Activity/Authentication, VPC Flow to Network Activity, Route 53 to DNS).
- S26. Micro Focus ArcSight, "CEF Implementation Standard", chapter 1. https://microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm
  Use: CEF header layout (7 pipe fields then extension); in the extension "=" must be escaped as \= and "\" as \\, pipes need no escaping. The parser splits on unescaped "=" only; the bundled WAF sample was corrected to the escaped form.
- S27. IBM QRadar, "LEEF event components". https://www.ibm.com/docs/SS42VS_DSM/com.ibm.dsm.doc/c_LEEF_Format_Guide_LEEFeventcomps.html
  Use: LEEF 2.0 header LEEF:2.0|Vendor|Product|Version|EventID|Delimiter|, delimiter given as one character or as x/0x plus 1 to 4 hex digits; default attribute separator is tab.
- S28. Elastic, "ECS allowed values: event.category". https://www.elastic.co/guide/en/ecs/current/ecs-allowed-values-event-category.html
  Use: the 20 allowed categories; file expects access/change/creation/deletion/info, authentication start/end/info, process access/change/end/info/start, network access ... start. parse_ecs maps file creation -> OCSF 1001 create, access -> read, others -> update.
- S29. Google Cloud, "Understanding audit logs". https://docs.cloud.google.com/logging/docs/audit/understanding-audit-logs
  Use: protoPayload.@type type.googleapis.com/google.cloud.audit.AuditLog, serviceName, methodName, authenticationInfo.principalEmail; parse_gcp_audit keys on exactly these. The page shows status as an empty object in its sample; treating a non-zero status.code as failure is our reading of the AuditLog status field, not stated on that page.
- S30. auditd.conf(5) man page. https://man7.org/linux/man-pages/man5/auditd.conf.5.html
  Use: name_format (none, hostname, fqd, numeric, user) controls whether a node name is inserted into each audit event; default none. The page does not show the record layout; the "node=<name> type=..." prefix form the parser accepts is taken from common collector output and is NOT confirmed by a source read this run.
- S31. Loghub (logpai), system log datasets for log analytics research. https://github.com/logpai/loghub
  Use: REAL data. OpenSSH/OpenSSH_2k.log and Linux/Linux_2k.log (2,000 lines each, the repository's 2k samples) run through the raw path. Found the pam_unix plus sshd double logging of one attempt (dedupe_pam) and a 28-account spray from one source. "Freely available for research or academic work"; the files are not redistributed in the code, only tests in the same layout with synthetic users.
- S32. OTRF Security-Datasets. https://github.com/OTRF/Security-Datasets
  Use: REAL data. atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip (6,026 events, flat Windows JSON). Drove parse_win_json, the lsass access mask rule and the process GUID to user join. Not redistributed.
- S33. Microsoft, "Process Security and Access Rights". https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights
  Use: PROCESS_VM_READ 0x0010 (ReadProcessMemory), PROCESS_QUERY_LIMITED_INFORMATION 0x1000, PROCESS_SUSPEND_RESUME 0x0800 (so 0x2000 and 0x1000 carry no read). Basis for ocsf.lsass_read.
- S34. Elastic, "Potential Credential Access via DCSync". https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/credential_access_dcsync_replication_rights
  Use: Security 4662 with AccessMask 0x100 and a replication right (DS-Replication-Get-Changes names or GUIDs 1131f6aa / 1131f6ad / 89e95b76), excluding SubjectUserName *$ and MSOL_* and SID S-1-0-0. Implemented as parse of 4662 -> API Activity drsuapi:DsGetNCChanges -> rule_cred_dcsync T1003.006 (onboarding path, not in the scored tables).
