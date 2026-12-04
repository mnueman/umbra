# Subagent: Fetch ATT&CK v19 sub-technique lists

Source: agent-a9784b815d3eb4628.jsonl

## Task given to the subagent (verbatim)

Fetch these four public MITRE ATT&CK Enterprise tactic pages and report, for each tactic, the COMPLETE list of techniques AND their sub-techniques exactly as the page lists them (IDs like T1087 and T1087.001 plus names). Also report the ATT&CK version number shown on the site (page footer or version banner).

https://attack.mitre.org/tactics/TA0007/   (Discovery)
https://attack.mitre.org/tactics/TA0008/   (Lateral Movement)
https://attack.mitre.org/tactics/TA0009/   (Collection)
https://attack.mitre.org/tactics/TA0040/   (Impact)

Output format, per tactic:
TACTIC <name> <TA id> - <N> techniques, <M> sub-techniques
- T#### <technique name>: [T####.001 <name>, T####.002 <name>, ...] (or "no sub-techniques")

Be exact: copy IDs verbatim, do not add or infer any ID that is not on the page. If a page fails to load, say so for that page.

## Final report (verbatim)

All four pages loaded (HTTP 200). Final URLs read: https://attack.mitre.org/tactics/TA0007/, https://attack.mitre.org/tactics/TA0008/, https://attack.mitre.org/tactics/TA0009/, https://attack.mitre.org/tactics/TA0040/

ATT&CK version shown on each page: footer reads "ATT&CK content v20.1" and "Website v5.2.1" (Website Changelog link). Version permalinks use /versions/v20/. So the ATT&CK version is v20.1.

Counts: each page's "Techniques: N" heading counts top-level techniques only. My tallies match that. Sub-technique counts are my own tally of the listed entries.

TACTIC Discovery TA0007 - 34 techniques, 15 sub-techniques
- T1087 Account Discovery: [T1087.001 Local Account, T1087.002 Domain Account, T1087.003 Email Account, T1087.004 Cloud Account]
- T1010 Application Window Discovery: no sub-techniques
- T1217 Browser Information Discovery: no sub-techniques
- T1580 Cloud Infrastructure Discovery: no sub-techniques
- T1538 Cloud Service Dashboard: no sub-techniques
- T1526 Cloud Service Discovery: no sub-techniques
- T1619 Cloud Storage Object Discovery: no sub-techniques
- T1613 Container and Resource Discovery: no sub-techniques
- T1622 Debugger Evasion: no sub-techniques
- T1652 Device Driver Discovery: no sub-techniques
- T1482 Domain Trust Discovery: no sub-techniques
- T1083 File and Directory Discovery: no sub-techniques
- T1615 Group Policy Discovery: no sub-techniques
- T1680 Local Storage Discovery: no sub-techniques
- T1654 Log Enumeration: no sub-techniques
- T1046 Network Service Discovery: no sub-techniques
- T1135 Network Share Discovery: no sub-techniques
- T1040 Network Sniffing: no sub-techniques
- T1201 Password Policy Discovery: no sub-techniques
- T1120 Peripheral Device Discovery: no sub-techniques
- T1069 Permission Groups Discovery: [T1069.001 Local Groups, T1069.002 Domain Groups, T1069.003 Cloud Groups]
- T1057 Process Discovery: no sub-techniques
- T1012 Query Registry: no sub-techniques
- T1018 Remote System Discovery: no sub-techniques
- T1518 Software Discovery: [T1518.001 Security Software Discovery, T1518.002 Backup Software Discovery]
- T1082 System Information Discovery: no sub-techniques
- T1614 System Location Discovery: [T1614.001 System Language Discovery]
- T1016 System Network Configuration Discovery: [T1016.001 Internet Connection Discovery, T1016.002 Wi-Fi Discovery]
- T1049 System Network Connections Discovery: no sub-techniques
- T1033 System Owner/User Discovery: no sub-techniques
- T1007 System Service Discovery: no sub-techniques
- T1124 System Time Discovery: no sub-techniques
- T1673 Virtual Machine Discovery: no sub-techniques
- T1497 Virtualization/Sandbox Evasion: [T1497.001 System Checks, T1497.002 User Activity Based Checks, T1497.003 Time Based Checks]

TACTIC Lateral Movement TA0008 - 9 techniques, 14 sub-techniques
- T1210 Exploitation of Remote Services: no sub-techniques
- T1534 Internal Spearphishing: no sub-techniques
- T1570 Lateral Tool Transfer: no sub-techniques
- T1563 Remote Service Session Hijacking: [T1563.001 SSH Hijacking, T1563.002 RDP Hijacking]
- T1021 Remote Services: [T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1021.003 Distributed Component Object Model, T1021.004 SSH, T1021.005 VNC, T1021.006 Windows Remote Management, T1021.007 Cloud Services, T1021.008 Direct Cloud VM Connections]
- T1091 Replication Through Removable Media: no sub-techniques
- T1072 Software Deployment Tools: no sub-techniques
- T1080 Taint Shared Content: no sub-techniques
- T1550 Use Alternate Authentication Material: [T1550.001 Application Access Token, T1550.002 Pass the Hash, T1550.003 Pass the Ticket, T1550.004 Web Session Cookie]

TACTIC Collection TA0009 - 17 techniques, 24 sub-techniques
- T1557 Adversary-in-the-Middle: [T1557.001 Name Resolution Poisoning and SMB Relay, T1557.002 ARP Cache Poisoning, T1557.003 DHCP Spoofing, T1557.004 Evil Twin]
- T1560 Archive Collected Data: [T1560.001 Archive via Utility, T1560.002 Archive via Library, T1560.003 Archive via Custom Method]
- T1123 Audio Capture: no sub-techniques
- T1119 Automated Collection: no sub-techniques
- T1185 Browser Session Hijacking: no sub-techniques
- T1115 Clipboard Data: no sub-techniques
- T1530 Data from Cloud Storage: no sub-techniques
- T1602 Data from Configuration Repository: [T1602.001 SNMP (MIB Dump), T1602.002 Network Device Configuration Dump]
- T1213 Data from Information Repositories: [T1213.001 Confluence, T1213.002 Sharepoint, T1213.003 Code Repositories, T1213.004 Customer Relationship Management Software, T1213.005 Messaging Applications, T1213.006 Databases]
- T1005 Data from Local System: no sub-techniques
- T1039 Data from Network Shared Drive: no sub-techniques
- T1025 Data from Removable Media: no sub-techniques
- T1074 Data Staged: [T1074.001 Local Data Staging, T1074.002 Remote Data Staging]
- T1114 Email Collection: [T1114.001 Local Email Collection, T1114.002 Remote Email Collection, T1114.003 Email Forwarding Rule]
- T1056 Input Capture: [T1056.001 Keylogging, T1056.002 GUI Input Capture, T1056.003 Web Portal Capture, T1056.004 Credential API Hooking]
- T1113 Screen Capture: no sub-techniques
- T1125 Video Capture: no sub-techniques

TACTIC Impact TA0040 - 15 techniques, 18 sub-techniques
- T1531 Account Access Removal: no sub-techniques
- T1485 Data Destruction: [T1485.001 Lifecycle-Triggered Deletion]
- T1486 Data Encrypted for Impact: no sub-techniques
- T1565 Data Manipulation: [T1565.001 Stored Data Manipulation, T1565.002 Transmitted Data Manipulation, T1565.003 Runtime Data Manipulation]
- T1491 Defacement: [T1491.001 Internal Defacement, T1491.002 External Defacement]
- T1561 Disk Wipe: [T1561.001 Disk Content Wipe, T1561.002 Disk Structure Wipe]
- T1667 Email Bombing: no sub-techniques
- T1499 Endpoint Denial of Service: [T1499.001 OS Exhaustion Flood, T1499.002 Service Exhaustion Flood, T1499.003 Application Exhaustion Flood, T1499.004 Application or System Exploitation]
- T1657 Financial Theft: no sub-techniques
- T1495 Firmware Corruption: no sub-techniques
- T1490 Inhibit System Recovery: no sub-techniques
- T1498 Network Denial of Service: [T1498.001 Direct Network Flood, T1498.002 Reflection Amplification]
- T1496 Resource Hijacking: [T1496.001 Compute Hijacking, T1496.002 Bandwidth Hijacking, T1496.003 SMS Pumping, T1496.004 Cloud Service Hijacking]
- T1489 Service Stop: no sub-techniques
- T1529 System Shutdown/Reboot: no sub-techniques

Note: the fetch tool returned these pages as summaries of their content, not verbatim text. The IDs and names above are as they appear on the pages, but I did not verify them against the raw HTML.
